#include "web_handlers.h"
#include "web_html.h"
#include "config.h"
#include "modem.h"
#include "push.h"
#include "auth.h"
#include "esim_manager.h"
#include "operator_manager.h"
#include "ota_manager.h"
#include "sim_manager.h"
#include "sms_process.h"
#include <atomic>
#include <esp_wifi.h>

// ---- 日志环形缓冲区 ----
String logBuffer[LOG_BUF_SIZE];
int logBufIdx = 0;
int logBufCount = 0;
static String _logLine;  // 行缓冲：logCapture 写入这里，logCaptureLn 提交整行
static bool _logLineTruncated = false;

static void _logAppendCurrent(const char* data, size_t length) {
  if (!data || length == 0 || _logLineTruncated) return;
  const size_t markerSize = 3;
  const size_t contentLimit = LOG_LINE_MAX_SIZE - markerSize;
  if (_logLine.length() >= contentLimit) {
    _logLine += "...";
    _logLineTruncated = true;
    return;
  }
  const size_t available = contentLimit - _logLine.length();
  const size_t accepted = length < available ? length : available;
  _logLine.concat(data, static_cast<unsigned int>(accepted));
  if (accepted < length) {
    _logLine += "...";
    _logLineTruncated = true;
  }
}

static void _logAppend(const String& line) {
  logBuffer[logBufIdx] = line;
  logBufIdx = (logBufIdx + 1) % LOG_BUF_SIZE;
  if (logBufCount < LOG_BUF_SIZE) logBufCount++;
}

static void _logCommit() {
  if (_logLine.length() > 0) {
    _logAppend(_logLine);
    _logLine = "";
  }
  _logLineTruncated = false;
}

void logCapture(const String& msg) {
  Serial.print(msg);
  _logAppendCurrent(msg.c_str(), msg.length());
}

void logCapture(const char* msg) {
  Serial.print(msg);
  _logAppendCurrent(msg, msg ? strlen(msg) : 0);
}

void logCaptureF(const char* fmt, ...) {
  char buf[256];
  va_list args;
  va_start(args, fmt);
  vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  Serial.print(buf);
  _logAppendCurrent(buf, strlen(buf));
  // 如果格式化字符串以 \n 结尾，则提交此行
  size_t len = strlen(buf);
  if (len > 0 && buf[len - 1] == '\n') {
    _logLine.trim();  // 去掉尾部空格和可能多余的 \n
    _logCommit();
  }
}

void logCaptureLn(const String& msg) {
  Serial.println(msg);
  _logAppendCurrent(msg.c_str(), msg.length());
  _logCommit();
}

void logCaptureLn(const char* msg) {
  Serial.println(msg);
  _logAppendCurrent(msg, msg ? strlen(msg) : 0);
  _logCommit();
}

// 所有管理路由统一的 Cookie 会话保护。
void sendJsonResponse(int status, const String &json) {
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  server.send(status, "application/json", json);
}

bool checkAuth() {
  return authRequire();
}

// 查询类 action 允许 GET;写操作(开关/重启等)仅限 POST
static bool requirePostMethod() {
  if (server.method() != HTTP_GET) return true;
  server.send(405, "application/json", "{\"success\":false,\"message\":\"写操作请使用 POST\"}");
  return false;
}

static bool requireModemRouteReady() {
  if (!modemIsBusy()) return true;
  server.send(409, "application/json",
              "{\"success\":false,\"message\":\"模组正在初始化或处理其他通信，请稍后重试\"}");
  return false;
}

// WiFi 扫描、凭据测试与运行期恢复均为非阻塞任务，避免在主循环中长时间
// 停止短信 URC 和模组状态处理。短暂断线先交给 SDK 自动重连，超过宽限期
// 后再逐个尝试已保存网络；全部失败则进入配置热点。
namespace {
constexpr unsigned long WIFI_TEST_QUEUE_MS = 700;
constexpr unsigned long WIFI_TEST_CONNECT_MS = 15000;
constexpr unsigned long WIFI_RECOVERY_GRACE_MS = 120000;
constexpr unsigned long WIFI_RECOVERY_ATTEMPT_MS = 12000;

enum WifiTestStage {
  WIFI_TEST_IDLE,
  WIFI_TEST_QUEUED,
  WIFI_TEST_SCANNING,
  WIFI_TEST_CONNECTING,
  WIFI_TEST_RESTORING
};

struct WifiTestJob {
  bool active = false;
  bool done = false;
  bool ok = false;
  bool restoreOk = true;
  bool previousConnected = false;
  bool previousHadAp = false;
  bool previousAutoReconnect = true;
  bool saveOnSuccess = false;
  bool saved = false;
  bool traceRequested = false;
  bool legacyRequested = false;
  bool legacyApplied = false;
  uint8_t originalProtocol = 0;
  bool associationReached = false;
  unsigned failureReason = 0;
  int targetChannel = 0;
  WifiTestStage stage = WIFI_TEST_IDLE;
  unsigned long stageAt = 0;
  unsigned long updatedAt = 0;
  String targetSsid;
  String targetPass;
  String previousSsid;
  String previousPass;
  String targetIp;
  int targetRssi = 0;
  String message = "尚未测试";
};

WifiTestJob wifiTestJob;
std::atomic<unsigned> stationFailureReason{0};
std::atomic<bool> stationAssociated{false};
struct WifiTrace {
  uint8_t station[6]{};
  uint8_t accessPoint[6]{};
  bool enabled = false;
  std::atomic<bool> active{false};
  std::atomic<unsigned> beacons{0};
  std::atomic<unsigned> probes{0};
  std::atomic<unsigned> auth{0};
  std::atomic<unsigned> assoc{0};
  std::atomic<unsigned> disconnects{0};
  std::atomic<int> authStatus{-1};
  std::atomic<int> assocStatus{-1};
  std::atomic<int> disconnectReason{-1};
};
WifiTrace wifiTrace;
unsigned long wifiDownSince = 0;
bool wifiRecoveryActive = false;
int wifiRecoveryNextIndex = 0;
int wifiRecoveryTryingIndex = -1;
unsigned long wifiRecoveryAttemptAt = 0;

bool wifiModeHasAp() {
  wifi_mode_t mode = WiFi.getMode();
  return mode == WIFI_AP || mode == WIFI_AP_STA;
}

int configuredWifiIndex(const String &ssid) {
  for (int i = 0; i < WIFI_NETS_MAX; ++i) {
    if (config.wifiNets[i].ssid == ssid) return i;
  }
  return -1;
}

uint16_t frameField(const uint8_t *bytes) {
  return bytes[0] | (uint16_t(bytes[1]) << 8);
}

void countWifiManagementFrame(void *data, wifi_promiscuous_pkt_type_t type) {
  if (!wifiTrace.active.load(std::memory_order_acquire) || type != WIFI_PKT_MGMT) return;
  const auto *packet = static_cast<const wifi_promiscuous_pkt_t *>(data);
  const auto *frame = packet->payload;
  const unsigned size = packet->rx_ctrl.sig_len;
  if (packet->rx_ctrl.rx_state || size < 28 || memcmp(frame + 10, wifiTrace.accessPoint, 6)) return;
  const uint8_t subtype = frame[0] & 0xf0;
  if (subtype == 0x80) {
    wifiTrace.beacons.store(wifiTrace.beacons.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    return;
  }
  if (memcmp(frame + 4, wifiTrace.station, 6) || (frame[1] & 0x40)) return;
  switch (subtype) {
    case 0x50:
      wifiTrace.probes.store(wifiTrace.probes.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
      break;
    case 0xb0:
      if (size < 34) break;
      wifiTrace.auth.store(wifiTrace.auth.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
      wifiTrace.authStatus.store(frameField(frame + 28), std::memory_order_relaxed);
      break;
    case 0x10:
    case 0x30:
      if (size < 34) break;
      wifiTrace.assoc.store(wifiTrace.assoc.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
      wifiTrace.assocStatus.store(frameField(frame + 26), std::memory_order_relaxed);
      break;
    case 0xa0:
    case 0xc0:
      if (size < 30) break;
      wifiTrace.disconnects.store(wifiTrace.disconnects.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
      wifiTrace.disconnectReason.store(frameField(frame + 24), std::memory_order_relaxed);
      break;
  }
}

void beginWifiTrace(const uint8_t *bssid) {
  wifiTrace.enabled = false;
  wifiTrace.beacons.store(0);
  wifiTrace.probes.store(0);
  wifiTrace.auth.store(0);
  wifiTrace.assoc.store(0);
  wifiTrace.disconnects.store(0);
  wifiTrace.authStatus.store(-1);
  wifiTrace.assocStatus.store(-1);
  wifiTrace.disconnectReason.store(-1);
  if (!bssid || esp_wifi_get_mac(WIFI_IF_STA, wifiTrace.station) != ESP_OK) return;
  memcpy(wifiTrace.accessPoint, bssid, sizeof(wifiTrace.accessPoint));
  wifi_promiscuous_filter_t filter{WIFI_PROMIS_FILTER_MASK_MGMT};
  if (esp_wifi_set_promiscuous_filter(&filter) != ESP_OK ||
      esp_wifi_set_promiscuous_rx_cb(countWifiManagementFrame) != ESP_OK) return;
  wifiTrace.enabled = esp_wifi_set_promiscuous(true) == ESP_OK;
  wifiTrace.active.store(wifiTrace.enabled, std::memory_order_release);
}

void stopWifiTrace() {
  if (wifiTrace.active.load(std::memory_order_acquire)) {
    wifiTrace.active.store(false, std::memory_order_release);
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(nullptr);
  }
}

String explainConnectionFailure() {
  switch (wifiTestJob.failureReason) {
    case WIFI_REASON_AUTH_FAIL:
    case WIFI_REASON_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
      return "WiFi 认证或加密握手失败，请核对密码与路由器的加密方式";
    case WIFI_REASON_AUTH_EXPIRE:
      return "WiFi 认证超时或已失效";
    case WIFI_REASON_STA_LEAVING:
      return "WiFi 在取得 IP 前退出连接";
    case WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY:
    case WIFI_REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD:
      return "找到了目标 WiFi，但加密方式不兼容";
    case WIFI_REASON_NO_AP_FOUND:
      return "连接时未找到目标 WiFi";
    case WIFI_REASON_ASSOC_FAIL:
    case WIFI_REASON_ASSOC_TOOMANY:
      return "路由器拒绝关联，请检查接入限制";
    default:
      return wifiTestJob.associationReached ? "已关联路由器，但未取得 DHCP 地址" : "WiFi 连接测试失败";
  }
}

void finishWifiTest(bool restoreOk) {
  stopWifiTrace();
  if (wifiTestJob.saveOnSuccess) WiFi.setAutoReconnect(wifiTestJob.previousAutoReconnect);
  wifiTestJob.active = false;
  wifiTestJob.done = true;
  wifiTestJob.restoreOk = restoreOk;
  wifiTestJob.stage = WIFI_TEST_IDLE;
  wifiTestJob.updatedAt = millis();
  wifiTestJob.targetPass = "";
  wifiTestJob.previousPass = "";
  if (wifiTestJob.saved) {
    wifiTestJob.message = "WiFi 已连接并保存为主用网络";
  } else if (wifiTestJob.saveOnSuccess && wifiTestJob.targetIp.length()) {
    wifiTestJob.message = "WiFi 连接成功，但保存配置失败，已尝试恢复原网络";
  } else if (wifiTestJob.ok) {
    wifiTestJob.message = restoreOk
                              ? "WiFi 连接测试成功，已恢复测试前的网络"
                              : "WiFi 连接测试成功，但原网络未恢复，已开启配置热点";
  } else {
    wifiTestJob.message = explainConnectionFailure();
    if (wifiTestJob.failureReason) wifiTestJob.message += "（原因码 " + String(wifiTestJob.failureReason) + "）";
    wifiTestJob.message += restoreOk ? "，已恢复测试前的网络" : "，已开启配置热点";
  }
  logCaptureLn(wifiTestJob.message);
}

bool saveConnectedWifiAsPrimary() {
  WifiNet previous[WIFI_NETS_MAX];
  for (int i = 0; i < WIFI_NETS_MAX; ++i) previous[i] = config.wifiNets[i];
  int backups = 0;
  for (const WifiNet &net : previous) {
    backups += net.ssid.length() && net.ssid != wifiTestJob.targetSsid;
  }
  if (backups >= WIFI_NETS_MAX) return false;
  WifiNet &primary = config.wifiNets[0];
  primary.ssid = wifiTestJob.targetSsid;
  primary.pass = wifiTestJob.targetPass;
  primary.ip = wifiTestJob.targetIp;
  primary.gw = WiFi.gatewayIP().toString();
  primary.mask = WiFi.subnetMask().toString();
  primary.dns = WiFi.dnsIP().toString();
  int next = 1;
  for (int i = 0; i < WIFI_NETS_MAX; ++i) {
    if (previous[i].ssid.length() && previous[i].ssid != primary.ssid) {
      config.wifiNets[next++] = previous[i];
    }
  }
  while (next < WIFI_NETS_MAX) config.wifiNets[next++] = WifiNet();
  saveConfig();
  bool saved = false;
  if (preferences.begin("sms_config", true)) {
    saved = preferences.getString("wifi0ssid", "") == primary.ssid &&
            preferences.getString("wifi0pass", "") == primary.pass;
    preferences.end();
  }
  if (!saved) {
    for (int i = 0; i < WIFI_NETS_MAX; ++i) config.wifiNets[i] = previous[i];
    saveConfig();
  }
  return saved;
}

void startWifiTestRestore() {
  stopWifiTrace();
  WiFi.disconnect(false, false);
  if (wifiTestJob.legacyApplied) esp_wifi_set_protocol(WIFI_IF_STA, wifiTestJob.originalProtocol);
  if (wifiTestJob.saveOnSuccess) WiFi.setAutoReconnect(wifiTestJob.previousAutoReconnect);
  if (wifiTestJob.previousConnected && wifiTestJob.previousSsid.length()) {
    WiFi.mode(wifiTestJob.previousHadAp ? WIFI_AP_STA : WIFI_STA);
    WiFi.begin(wifiTestJob.previousSsid.c_str(), wifiTestJob.previousPass.c_str());
    wifiTestJob.stage = WIFI_TEST_RESTORING;
    wifiTestJob.stageAt = millis();
    return;
  }
  if (wifiTestJob.previousHadAp) {
    if (wifiTestJob.saveOnSuccess) wifiStartAp();
    else WiFi.mode(WIFI_AP);
    finishWifiTest(true);
    return;
  }
  wifiStartAp();
  finishWifiTest(false);
}

void beginWifiTestConnection(int candidates) {
  int target = -1;
  if (wifiTestJob.saveOnSuccess) {
    for (int i = 0; i < candidates; ++i) {
      if (WiFi.SSID(i) != wifiTestJob.targetSsid) continue;
      if (wifiTestJob.targetPass.length() && WiFi.encryptionType(i) == WIFI_AUTH_OPEN) continue;
      if (target < 0 || WiFi.RSSI(i) > WiFi.RSSI(target)) target = i;
    }
  }
  uint8_t bssid[6];
  const bool directed = target >= 0 && WiFi.BSSID(target);
  if (directed) {
    wifiTestJob.targetChannel = WiFi.channel(target);
    memcpy(bssid, WiFi.BSSID(target), sizeof(bssid));
  }
  WiFi.scanDelete();
  stationFailureReason.store(0, std::memory_order_relaxed);
  stationAssociated.store(false, std::memory_order_relaxed);
  if (wifiTestJob.legacyRequested &&
      esp_wifi_get_protocol(WIFI_IF_STA, &wifiTestJob.originalProtocol) == ESP_OK) {
    wifiTestJob.legacyApplied = esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G) == ESP_OK;
  }
  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  if (wifiTestJob.traceRequested) beginWifiTrace(directed ? bssid : nullptr);
  WiFi.begin(wifiTestJob.targetSsid.c_str(), wifiTestJob.targetPass.c_str(), wifiTestJob.targetChannel,
             directed ? bssid : nullptr);
  wifiTestJob.stage = WIFI_TEST_CONNECTING;
  wifiTestJob.stageAt = millis();
  wifiTestJob.message = "正在验证 WiFi 名称和密码";
  logCaptureLn(String("开始测试WiFi: ") + wifiTestJob.targetSsid);
}

void serviceWifiTest() {
  if (!wifiTestJob.active) return;
  unsigned long elapsed = millis() - wifiTestJob.stageAt;
  if (wifiTestJob.stage == WIFI_TEST_QUEUED) {
    if (elapsed < WIFI_TEST_QUEUE_MS) return;
    WiFi.scanDelete();
    WiFi.mode(wifiTestJob.previousHadAp && !wifiTestJob.saveOnSuccess ? WIFI_AP_STA : WIFI_STA);
    WiFi.disconnect(false, false);
    if (wifiTestJob.saveOnSuccess) {
      WiFi.setAutoReconnect(false);
      WiFi.setScanMethod(WIFI_ALL_CHANNEL_SCAN);
      WiFi.scanNetworks(true, true, false, 150);
      wifiTestJob.stage = WIFI_TEST_SCANNING;
      wifiTestJob.stageAt = millis();
      wifiTestJob.message = "正在寻找目标 WiFi 的接入点";
    } else {
      beginWifiTestConnection(0);
    }
    return;
  }
  if (wifiTestJob.stage == WIFI_TEST_SCANNING) {
    int candidates = WiFi.scanComplete();
    if (candidates != WIFI_SCAN_RUNNING) {
      beginWifiTestConnection(candidates);
    } else if (elapsed >= 10000) {
      WiFi.scanDelete();
      wifiTestJob.failureReason = WIFI_REASON_NO_AP_FOUND;
      startWifiTestRestore();
    }
    return;
  }
  if (wifiTestJob.stage == WIFI_TEST_CONNECTING) {
    if (WiFi.status() == WL_CONNECTED && WiFi.SSID() == wifiTestJob.targetSsid &&
        WiFi.localIP() != IPAddress(0, 0, 0, 0)) {
      wifiTestJob.ok = true;
      wifiTestJob.targetIp = WiFi.localIP().toString();
      wifiTestJob.targetRssi = WiFi.RSSI();
      if (wifiTestJob.saveOnSuccess) {
        wifiTestJob.saved = saveConnectedWifiAsPrimary();
        if (wifiTestJob.saved) {
          if (wifiTestJob.previousHadAp) WiFi.mode(WIFI_STA);
          finishWifiTest(true);
          return;
        }
        wifiTestJob.ok = false;
      }
      wifiTestJob.message = "目标 WiFi 已连接，正在恢复测试前的网络";
      startWifiTestRestore();
    } else if (elapsed >= WIFI_TEST_CONNECT_MS) {
      wifiTestJob.ok = false;
      wifiTestJob.associationReached = stationAssociated.load(std::memory_order_relaxed);
      wifiTestJob.failureReason = stationFailureReason.load(std::memory_order_relaxed);
      wifiTestJob.message = "目标 WiFi 连接超时，正在恢复测试前的网络";
      startWifiTestRestore();
    }
    return;
  }
  if (wifiTestJob.stage == WIFI_TEST_RESTORING) {
    if (WiFi.status() == WL_CONNECTED && WiFi.SSID() == wifiTestJob.previousSsid) {
      finishWifiTest(true);
    } else if (elapsed >= WIFI_TEST_CONNECT_MS) {
      wifiStartAp();
      finishWifiTest(false);
    }
  }
}

void startNextWifiRecoveryAttempt() {
  while (wifiRecoveryNextIndex < WIFI_NETS_MAX &&
         config.wifiNets[wifiRecoveryNextIndex].ssid.length() == 0) {
    ++wifiRecoveryNextIndex;
  }
  if (wifiRecoveryNextIndex >= WIFI_NETS_MAX) {
    wifiRecoveryActive = false;
    logCaptureLn(String("所有已保存WiFi均无法连接，进入手动配网阶段"));
    wifiStartAp();
    return;
  }
  wifiRecoveryTryingIndex = wifiRecoveryNextIndex++;
  WifiNet &net = config.wifiNets[wifiRecoveryTryingIndex];
  WiFi.scanDelete();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(false, false);
  WiFi.begin(net.ssid.c_str(), net.pass.c_str());
  wifiRecoveryAttemptAt = millis();
  logCaptureLn(String("WiFi保活尝试: ") + net.ssid);
}
}  // namespace

void wifiBeginDiagnostics() {
  WiFi.onEvent([](WiFiEvent_t event, WiFiEventInfo_t info) {
    if (event == ARDUINO_EVENT_WIFI_STA_CONNECTED) {
      stationAssociated.store(true, std::memory_order_relaxed);
      stationFailureReason.store(0, std::memory_order_relaxed);
    } else if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
      unsigned reason = info.wifi_sta_disconnected.reason;
      if (reason != WIFI_REASON_ASSOC_LEAVE && reason != WIFI_REASON_AUTH_LEAVE) {
        stationAssociated.store(false, std::memory_order_relaxed);
        stationFailureReason.store(reason, std::memory_order_relaxed);
      }
    }
  });
}

bool wifiProvisioningMode() {
  return wifiModeHasAp();
}

bool wifiStartScan(String &message) {
  if (wifiTestJob.active || wifiRecoveryActive) {
    message = "WiFi 正在连接或恢复，请稍后再扫描";
    return false;
  }
  if (WiFi.scanComplete() == WIFI_SCAN_RUNNING) {
    message = "WiFi 扫描正在进行";
    return true;
  }
  WiFi.scanDelete();
  if (WiFi.getMode() == WIFI_AP) WiFi.mode(WIFI_AP_STA);
  int result = WiFi.scanNetworks(true, true, false, 180);
  if (result == WIFI_SCAN_FAILED) {
    message = "无法启动 WiFi 扫描";
    return false;
  }
  message = "正在扫描附近 WiFi";
  return true;
}

String wifiScanStatusJson() {
  int count = WiFi.scanComplete();
  if (count == WIFI_SCAN_RUNNING) {
    return "{\"ok\":true,\"state\":\"scanning\",\"networks\":[]}";
  }
  if (count == WIFI_SCAN_FAILED) {
    return "{\"ok\":true,\"state\":\"idle\",\"networks\":[]}";
  }
  String json;
  json.reserve(300 + min(count, 40) * 110);
  json = "{\"ok\":true,\"state\":\"complete\",\"networks\":[";
  bool first = true;
  int limit = min(count, 40);
  for (int i = 0; i < limit; ++i) {
    String ssid = WiFi.SSID(i);
    if (!ssid.length()) continue;
    bool duplicate = false;
    for (int k = 0; k < i; ++k) {
      if (WiFi.SSID(k) == ssid) {
        duplicate = true;
        break;
      }
    }
    if (duplicate) continue;
    int savedIndex = configuredWifiIndex(ssid);
    if (!first) json += ',';
    first = false;
    json += "{\"ssid\":\"" + jsonEscape(ssid) + "\",\"rssi\":" + String(WiFi.RSSI(i)) +
            ",\"channel\":" + String(WiFi.channel(i)) + ",\"authMode\":" +
            String(static_cast<int>(WiFi.encryptionType(i))) + ",\"secure\":" +
            String(WiFi.encryptionType(i) == WIFI_AUTH_OPEN ? "false" : "true") +
            ",\"saved\":" + String(savedIndex >= 0 ? "true" : "false") +
            ",\"connected\":" + String(WiFi.isConnected() && WiFi.SSID() == ssid ? "true" : "false") + "}";
  }
  json += "]}";
  return json;
}

bool wifiStartConnectionTest(const String &ssidValue, const String &passValue, String &message,
                             bool saveOnSuccess) {
  String ssid = ssidValue;
  String pass = passValue;
  if (!saveOnSuccess) ssid.trim();
  if (!ssid.length() || ssid.length() > 32 || pass.length() > 64) {
    message = "WiFi 名称或密码长度无效";
    return false;
  }
  if (wifiTestJob.active || wifiRecoveryActive || WiFi.scanComplete() == WIFI_SCAN_RUNNING) {
    message = "WiFi 正在扫描、连接或恢复，请稍后再测试";
    return false;
  }
  if (saveOnSuccess && configuredWifiIndex(ssid) < 0) {
    int storedCount = 0;
    for (const WifiNet &net : config.wifiNets) storedCount += net.ssid.length() > 0;
    if (storedCount >= WIFI_NETS_MAX) {
      message = "已保存 5 个 WiFi，请先在管理页移除一个再添加新网络";
      return false;
    }
  }
  wifi_mode_t mode = WiFi.getMode();
  wifiTestJob = WifiTestJob();
  wifiTestJob.active = true;
  wifiTestJob.stage = WIFI_TEST_QUEUED;
  wifiTestJob.stageAt = millis();
  wifiTestJob.updatedAt = millis();
  wifiTestJob.targetSsid = ssid;
  wifiTestJob.targetPass = pass;
  wifiTestJob.saveOnSuccess = saveOnSuccess;
  wifiTestJob.previousConnected = WiFi.status() == WL_CONNECTED;
  wifiTestJob.previousHadAp = mode == WIFI_AP || mode == WIFI_AP_STA;
  wifiTestJob.previousAutoReconnect = WiFi.getAutoReconnect();
  if (wifiTestJob.previousConnected) {
    wifiTestJob.previousSsid = WiFi.SSID();
    int index = configuredWifiIndex(wifiTestJob.previousSsid);
    if (index >= 0) wifiTestJob.previousPass = config.wifiNets[index].pass;
  }
  wifiTestJob.message = "测试已排队，管理连接可能短暂中断";
  message = wifiTestJob.message;
  return true;
}

bool wifiRetrySavedNetwork(const String &ssid, String &message) {
  int index = configuredWifiIndex(ssid);
  if (index < 0) {
    message = "设备没有保存该网络";
    return false;
  }
  return wifiStartConnectionTest(config.wifiNets[index].ssid, config.wifiNets[index].pass, message, true);
}

bool wifiStartUsbWifiTrace(const String &ssid, const String &pass, bool legacy, String &message) {
  if (!wifiStartConnectionTest(ssid, pass, message, true)) return false;
  wifiTestJob.traceRequested = true;
  wifiTestJob.legacyRequested = legacy;
  return true;
}

String wifiConnectionTestJson() {
  const char *state = wifiTestJob.active ? "running" : (wifiTestJob.done ? "complete" : "idle");
  int progress = 0;
  if (wifiTestJob.stage == WIFI_TEST_QUEUED) progress = 10;
  else if (wifiTestJob.stage == WIFI_TEST_SCANNING) progress = 30;
  else if (wifiTestJob.stage == WIFI_TEST_CONNECTING) progress = 55;
  else if (wifiTestJob.stage == WIFI_TEST_RESTORING) progress = 85;
  else if (wifiTestJob.done) progress = 100;
  String json;
  json.reserve(420);
  json = "{\"ok\":true,\"state\":\"" + String(state) + "\",\"active\":" +
         String(wifiTestJob.active ? "true" : "false") + ",\"done\":" +
         String(wifiTestJob.done ? "true" : "false") + ",\"success\":" +
         String(wifiTestJob.ok ? "true" : "false") + ",\"saved\":" +
         String(wifiTestJob.saved ? "true" : "false") + ",\"restoreOk\":" +
         String(wifiTestJob.restoreOk ? "true" : "false") + ",\"progress\":" +
         String(progress) + ",\"failureReason\":" + String(wifiTestJob.failureReason) +
         ",\"targetChannel\":" + String(wifiTestJob.targetChannel) +
         ",\"associated\":" + String(wifiTestJob.associationReached ? "true" : "false") +
         ",\"ssid\":\"" + jsonEscape(wifiTestJob.targetSsid) +
         "\",\"ip\":\"" + jsonEscape(wifiTestJob.targetIp) + "\",\"rssi\":" +
         String(wifiTestJob.targetRssi) + ",\"message\":\"" +
         jsonEscape(wifiTestJob.message) + "\",\"updatedAt\":" +
         String(wifiTestJob.updatedAt) + "}";
  if (wifiTestJob.traceRequested) {
    json.remove(json.length() - 1);
    json += String(",\"trace\":{\"enabled\":") + (wifiTrace.enabled ? "true" : "false") +
            ",\"legacy\":" + (wifiTestJob.legacyApplied ? "true" : "false") +
            ",\"beacons\":" + String(wifiTrace.beacons.load()) +
            ",\"probeReplies\":" + String(wifiTrace.probes.load()) +
            ",\"authReplies\":" + String(wifiTrace.auth.load()) +
            ",\"authStatus\":" + String(wifiTrace.authStatus.load()) +
            ",\"assocReplies\":" + String(wifiTrace.assoc.load()) +
            ",\"assocStatus\":" + String(wifiTrace.assocStatus.load()) +
            ",\"disconnects\":" + String(wifiTrace.disconnects.load()) +
            ",\"disconnectReason\":" + String(wifiTrace.disconnectReason.load()) + "}}";
  }
  return json;
}

void wifiMaintenanceLoop() {
  serviceWifiTest();
  if (wifiTestJob.active) return;
  if (wifiModeHasAp()) {
    wifiDownSince = 0;
    wifiRecoveryActive = false;
    return;
  }
  if (WiFi.status() == WL_CONNECTED) {
    if (wifiRecoveryActive) {
      logCaptureLn(String("WiFi保活恢复成功: ") + WiFi.SSID() + " · " + WiFi.localIP().toString());
    }
    wifiDownSince = 0;
    wifiRecoveryActive = false;
    wifiRecoveryNextIndex = 0;
    wifiRecoveryTryingIndex = -1;
    return;
  }
  if (!wifiDownSince) {
    wifiDownSince = millis();
    logCaptureLn(String("WiFi 已断开，等待自动重连"));
    return;
  }
  if (!wifiRecoveryActive) {
    if (millis() - wifiDownSince < WIFI_RECOVERY_GRACE_MS) return;
    wifiRecoveryActive = true;
    wifiRecoveryNextIndex = 0;
    wifiRecoveryTryingIndex = -1;
    logCaptureLn(String("WiFi 持续断开超过 2 分钟，开始逐个恢复已保存网络"));
    startNextWifiRecoveryAttempt();
    return;
  }
  if (wifiRecoveryTryingIndex >= 0 &&
      millis() - wifiRecoveryAttemptAt >= WIFI_RECOVERY_ATTEMPT_MS) {
    logCaptureLn(String("WiFi保活失败: ") + config.wifiNets[wifiRecoveryTryingIndex].ssid);
    startNextWifiRecoveryAttempt();
  }
}

// 依次尝试已配置的 WiFi 网络,成功返回 true(需在 HTTP 服务启动后调用)
bool wifiApplyStableIp(int idx);
bool wifiConnectAll() {
  if (WiFi.getMode() != WIFI_STA) WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  WiFi.setAutoReconnect(true);
  WiFi.setScanMethod(WIFI_ALL_CHANNEL_SCAN);
  WiFi.setSortMethod(WIFI_CONNECT_AP_BY_SIGNAL);
  for (int i = 0; i < WIFI_NETS_MAX; i++) {
    if (config.wifiNets[i].ssid.length() == 0) continue;
    logCaptureLn(String("尝试连接WiFi: ") + config.wifiNets[i].ssid);
    WiFi.disconnect(true);
    delay(200);
    WiFi.begin(config.wifiNets[i].ssid.c_str(), config.wifiNets[i].pass.c_str());
    unsigned long start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 12000) {
      server.handleClient();
      delay(50);
    }
    if (WiFi.status() == WL_CONNECTED) {
      if (wifiApplyStableIp(i)) return true;
      logCaptureLn(String("IP 记忆回退后仍失败: ") + config.wifiNets[i].ssid);
    }
    logCaptureLn(String("WiFi 连接失败: ") + config.wifiNets[i].ssid);
  }
  return false;
}

// IP 记忆:同网络复用首次地址;网关或掩码变化时重学。
// 回切失败时回退 DHCP 重连,仍失败返回 false 视为连接失败。
bool wifiApplyStableIp(int idx) {
  if (idx < 0 || idx >= WIFI_NETS_MAX) return true;
  WifiNet &net = config.wifiNets[idx];
  String curIp = WiFi.localIP().toString();
  String curGw = WiFi.gatewayIP().toString();
  String curMask = WiFi.subnetMask().toString();
  String curDns = WiFi.dnsIP().toString();
  if (net.ip.length() == 0 || net.gw != curGw || net.mask != curMask) {
    net.ip = curIp;
    net.gw = curGw;
    net.mask = curMask;
    net.dns = curDns;
    saveConfig();
    logCaptureLn(String("IP 记忆已更新: ") + curIp);
    return true;
  }
  if (curIp == net.ip) return true;
  IPAddress bindIp, bindGw, bindMask, bindDns;
  if (!bindIp.fromString(net.ip) || !bindGw.fromString(net.gw) ||
      !bindMask.fromString(net.mask) ||
      !(net.dns.length() == 0 || bindDns.fromString(net.dns))) {
    return true;
  }
  if (net.dns.length() == 0) bindDns = bindGw;
  logCaptureLn(String("切回记忆 IP: ") + net.ip);
  WiFi.config(bindIp, bindGw, bindMask, bindDns);
  WiFi.reconnect();
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 8000) {
    server.handleClient();
    delay(50);
  }
  if (WiFi.status() == WL_CONNECTED) return true;
  logCaptureLn(String("记忆 IP 回切失败,回退 DHCP"));
  IPAddress zero = IPAddress(0, 0, 0, 0);
  WiFi.config(zero, zero, zero, zero);
  WiFi.reconnect();
  start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 8000) {
    server.handleClient();
    delay(50);
  }
  return WiFi.status() == WL_CONNECTED;
}

// 无可用WiFi时开放配置热点,供首次配置使用
void wifiStartAp() {
  wifiRecoveryActive = false;
  wifiRecoveryNextIndex = 0;
  wifiRecoveryTryingIndex = -1;
  wifiDownSince = 0;
  WiFi.disconnect(false, false);
  WiFi.mode(WIFI_AP);
  bool ok = WiFi.softAP("sms-forwarder");
  if (ok) {
    logCaptureLn(String("⚠️ 无可用WiFi，已开启配置热点 sms-forwarder，请连接后访问 http://192.168.4.1"));
  } else {
    logCaptureLn(String("⚠️ 配置热点开启失败，设备将持续重试"));
    for (int i = 0; i < 3; i++) {
      delay(1000);
      if (WiFi.softAP("sms-forwarder")) {
        logCaptureLn(String("配置热点重试成功 sms-forwarder，http://192.168.4.1"));
        return;
      }
    }
  }
}

// 处理配置页面请求
void handleRoot() {
  server.sendHeader("Cache-Control", "no-store");
  server.sendHeader("X-Content-Type-Options", "nosniff");
  server.send_P(200, "text/html; charset=utf-8", htmlPage);
  return;
#if 0
  if (!checkAuth()) return;

  String html = String(htmlPage);
  html.replace("%IP%", WiFi.localIP().toString());
  html.replace("%WIFI_SSID%", String(WiFi.SSID()));
  html.replace("%FREE_HEAP%", String(ESP.getFreeHeap() / 1024) + " KB");
  long uptimeSec = millis() / 1000;
  char uptimeBuf[16];
  snprintf(uptimeBuf, sizeof(uptimeBuf), "%ld:%02ld:%02ld", uptimeSec / 3600, (uptimeSec % 3600) / 60, uptimeSec % 60);
  html.replace("%UPTIME%", String(uptimeBuf));
  html.replace("%WEB_USER%", config.webUser);
  html.replace("%WEB_PASS%", config.webPass);
  html.replace("%SMTP_SERVER%", config.smtpServer);
  html.replace("%SMTP_PORT%", String(config.smtpPort));
  html.replace("%SMTP_USER%", config.smtpUser);
  html.replace("%SMTP_PASS%", config.smtpPass);
  html.replace("%SMTP_SEND_TO%", config.smtpSendTo);
  html.replace("%ADMIN_PHONE%", config.adminPhone);
  html.replace("%NUMBER_BLACK_LIST%", config.numberBlackList);

  // 概览页面的配置状态
  bool emailOk = config.smtpServer.length() > 0 && config.smtpUser.length() > 0 &&
                 config.smtpPass.length() > 0 && config.smtpSendTo.length() > 0;
  html.replace("%SMTP_CHECK%", emailOk ? "已配置" : "未配置");
  html.replace("%MODEM_CHECK%", modemReady ? "已就绪" : "未就绪");
  int pushCount = 0;
  for (int i = 0; i < MAX_PUSH_CHANNELS; i++) {
    if (config.pushChannels[i].enabled) pushCount++;
  }
  html.replace("%PUSH_COUNT%", String(pushCount));

  // 生成推送通道HTML
  String channelsHtml = "";
  for (int i = 0; i < MAX_PUSH_CHANNELS; i++) {
    String idx = String(i);
    String enabledClass = config.pushChannels[i].enabled ? " enabled" : "";
    String checked = config.pushChannels[i].enabled ? " checked" : "";

    channelsHtml += "<div class=\"push-channel" + enabledClass + "\" id=\"channel" + idx + "\">";
    channelsHtml += "<div class=\"push-channel-header\">";
    channelsHtml += "<input type=\"checkbox\" name=\"push" + idx + "en\" id=\"push" + idx + "en\" onchange=\"toggleChannel(" + idx + ")\"" + checked + ">";
    channelsHtml += "<label for=\"push" + idx + "en\" class=\"label-inline\">启用推送通道 " + String(i + 1) + "</label>";
    channelsHtml += "</div>";
    channelsHtml += "<div class=\"push-channel-body\">";

    // 通道名称
    channelsHtml += "<div class=\"form-group\">";
    channelsHtml += "<label>通道名称</label>";
    channelsHtml += "<input type=\"text\" name=\"push" + idx + "name\" value=\"" + config.pushChannels[i].name + "\" placeholder=\"自定义名称\">";
    channelsHtml += "</div>";

    // 推送类型
    channelsHtml += "<div class=\"form-group\">";
    channelsHtml += "<label>推送方式</label>";
    channelsHtml += "<select name=\"push" + idx + "type\" id=\"push" + idx + "type\" onchange=\"updateTypeHint(" + idx + ")\">";
    channelsHtml += "<option value=\"1\"" + String(config.pushChannels[i].type == PUSH_TYPE_POST_JSON ? " selected" : "") + ">POST JSON（通用格式）</option>";
    channelsHtml += "<option value=\"2\"" + String(config.pushChannels[i].type == PUSH_TYPE_BARK ? " selected" : "") + ">Bark（iOS推送）</option>";
    channelsHtml += "<option value=\"3\"" + String(config.pushChannels[i].type == PUSH_TYPE_GET ? " selected" : "") + ">GET请求（参数在URL中）</option>";
    channelsHtml += "<option value=\"4\"" + String(config.pushChannels[i].type == PUSH_TYPE_DINGTALK ? " selected" : "") + ">钉钉机器人</option>";
    channelsHtml += "<option value=\"5\"" + String(config.pushChannels[i].type == PUSH_TYPE_PUSHPLUS ? " selected" : "") + ">PushPlus</option>";
    channelsHtml += "<option value=\"6\"" + String(config.pushChannels[i].type == PUSH_TYPE_SERVERCHAN ? " selected" : "") + ">Server酱</option>";
    channelsHtml += "<option value=\"7\"" + String(config.pushChannels[i].type == PUSH_TYPE_CUSTOM ? " selected" : "") + ">自定义模板</option>";
    channelsHtml += "<option value=\"8\"" + String(config.pushChannels[i].type == PUSH_TYPE_FEISHU ? " selected" : "") + ">飞书机器人</option>";
    channelsHtml += "<option value=\"9\"" + String(config.pushChannels[i].type == PUSH_TYPE_GOTIFY ? " selected" : "") + ">Gotify</option>";
    channelsHtml += "<option value=\"10\"" + String(config.pushChannels[i].type == PUSH_TYPE_TELEGRAM ? " selected" : "") + ">Telegram Bot</option>";
    channelsHtml += "</select>";
    channelsHtml += "<div class=\"push-type-hint\" id=\"hint" + idx + "\"></div>";
    channelsHtml += "</div>";

    // URL
    channelsHtml += "<div class=\"form-group\">";
    channelsHtml += "<label>推送URL/Webhook</label>";
    channelsHtml += "<input type=\"text\" name=\"push" + idx + "url\" value=\"" + config.pushChannels[i].url + "\" placeholder=\"http://your-server.com/api 或 webhook地址\">";
    channelsHtml += "</div>";

    // 额外参数区域（钉钉/PushPlus/Server酱等需要）
    channelsHtml += "<div id=\"extra" + idx + "\" style=\"display:none;\">";
    channelsHtml += "<div class=\"form-group\">";
    channelsHtml += "<label id=\"key1label" + idx + "\">参数1</label>";
    channelsHtml += "<input type=\"text\" name=\"push" + idx + "key1\" id=\"key1" + idx + "\" value=\"" + config.pushChannels[i].key1 + "\">";
    channelsHtml += "</div>";
    channelsHtml += "<div class=\"form-group\" id=\"key2group" + idx + "\">";
    channelsHtml += "<label id=\"key2label" + idx + "\">参数2</label>";
    channelsHtml += "<input type=\"text\" name=\"push" + idx + "key2\" id=\"key2" + idx + "\" value=\"" + config.pushChannels[i].key2 + "\">";
    channelsHtml += "</div>";
    channelsHtml += "</div>";

    // 自定义模板区域
    channelsHtml += "<div id=\"custom" + idx + "\" style=\"display:none;\">";
    channelsHtml += "<div class=\"form-group\">";
    channelsHtml += "<label>请求体模板（使用 {sender} {message} {timestamp} 占位符）</label>";
    channelsHtml += "<textarea name=\"push" + idx + "body\" rows=\"4\" style=\"width:100%;font-family:monospace;\">" + config.pushChannels[i].customBody + "</textarea>";
    channelsHtml += "</div>";
    channelsHtml += "</div>";

    channelsHtml += "</div></div>";
  }
  html.replace("%PUSH_CHANNELS%", channelsHtml);

  server.send(200, "text/html", html);
#endif
}



// 处理AT指令测试请求
void handleATCommand() {
  if (!authRequireCsrf()) return;
  if (esimIsBusy()) {
    server.send(409, "application/json", "{\"success\":false,\"message\":\"eSIM切换中，AT终端已锁定\"}");
    return;
  }
  if (!requireModemRouteReady()) return;

  String cmd = server.arg("cmd");
  bool success = false;
  String message = "";

  if (cmd.length() == 0) {
    message = "错误：指令不能为空";
  } else {
    logCaptureLn(String("网页端发送AT指令: " + cmd));
    String resp = sendATCommand(cmd.c_str(), 5000);
    logCaptureLn(String("模组响应: " + resp));

    if (resp.length() > 0) {
      success = true;
      message = resp;
    } else {
      message = "超时或无响应";
    }
  }

  String json = "{";
  json += "\"success\":" + String(success ? "true" : "false") + ",";
  json += "\"message\":\"" + jsonEscape(message) + "\"";
  json += "}";

  server.send(200, "application/json", json);
}

// 处理模组信息查询请求
void handleQuery() {
  if (!checkAuth()) return;
  if (esimIsBusy()) {
    server.send(409, "application/json", "{\"success\":false,\"message\":\"eSIM切换中，请稍后查询\"}");
    return;
  }
  if (!requireModemRouteReady()) return;

  String type = server.arg("type");
  String json = "{";
  bool success = false;
  String message = "";

  if (type == "ati") {
    // 固件信息查询
    String resp = sendATCommand("ATI", 2000);
    logCaptureLn(String("ATI响应: " + resp));

    if (resp.indexOf("OK") >= 0) {
      success = true;
      // 解析ATI响应
      String manufacturer = "未知";
      String model = "未知";
      String version = "未知";

      // 按行解析
      int lineStart = 0;
      int lineNum = 0;
      for (int i = 0; i < resp.length(); i++) {
        if (resp.charAt(i) == '\n' || i == resp.length() - 1) {
          String line = resp.substring(lineStart, i);
          line.trim();
          if (line.length() > 0 && line != "ATI" && line != "OK") {
            lineNum++;
            if (lineNum == 1) manufacturer = line;
            else if (lineNum == 2) model = line;
            else if (lineNum == 3) version = line;
          }
          lineStart = i + 1;
        }
      }

      message = "<table class='info-table'>";
      message += "<tr><td>制造商</td><td>" + manufacturer + "</td></tr>";
      message += "<tr><td>模组型号</td><td>" + model + "</td></tr>";
      message += "<tr><td>固件版本</td><td>" + version + "</td></tr>";
      message += "</table>";
    } else {
      message = "查询失败";
    }
  }
  else if (type == "signal") {
    // 信号质量查询
    String resp = sendATCommand("AT+CESQ", 2000);
    logCaptureLn(String("CESQ响应: " + resp));

    if (resp.indexOf("+CESQ:") >= 0) {
      success = true;
      // 解析 +CESQ: <rxlev>,<ber>,<rscp>,<ecno>,<rsrq>,<rsrp>
      int idx = resp.indexOf("+CESQ:");
      String params = resp.substring(idx + 6);
      int endIdx = params.indexOf('\r');
      if (endIdx < 0) endIdx = params.indexOf('\n');
      if (endIdx > 0) params = params.substring(0, endIdx);
      params.trim();

      // 分割参数
      String values[6];
      int valIdx = 0;
      int startPos = 0;
      for (int i = 0; i <= params.length() && valIdx < 6; i++) {
        if (i == params.length() || params.charAt(i) == ',') {
          values[valIdx] = params.substring(startPos, i);
          values[valIdx].trim();
          valIdx++;
          startPos = i + 1;
        }
      }

      // RSRP转换为dBm (0-97映射到-140到-44 dBm, 99表示未知)
      int rsrp = values[5].toInt();
      String rsrpStr;
      if (rsrp == 99 || rsrp == 255) {
        rsrpStr = "未知";
      } else {
        int rsrpDbm = -140 + rsrp;
        rsrpStr = String(rsrpDbm) + " dBm";
        if (rsrpDbm >= -80) rsrpStr += " (信号极好)";
        else if (rsrpDbm >= -90) rsrpStr += " (信号良好)";
        else if (rsrpDbm >= -100) rsrpStr += " (信号一般)";
        else if (rsrpDbm >= -110) rsrpStr += " (信号较弱)";
        else rsrpStr += " (信号很差)";
      }

      // RSRQ转换 (0-34映射到-19.5到-3 dB)
      int rsrq = values[4].toInt();
      String rsrqStr;
      if (rsrq == 99 || rsrq == 255) {
        rsrqStr = "未知";
      } else {
        float rsrqDb = -19.5 + rsrq * 0.5;
        rsrqStr = String(rsrqDb, 1) + " dB";
      }

      message = "<table class='info-table'>";
      message += "<tr><td>信号强度 (RSRP)</td><td>" + rsrpStr + "</td></tr>";
      message += "<tr><td>信号质量 (RSRQ)</td><td>" + rsrqStr + "</td></tr>";
      message += "<tr><td>原始数据</td><td>" + params + "</td></tr>";
      message += "</table>";
    } else {
      message = "查询失败";
    }
  }
  else if (type == "siminfo") {
    // SIM卡信息查询
    success = true;
    message = "<table class='info-table'>";

    // 查询IMSI
    String resp = sendATCommand("AT+CIMI", 2000);
    String imsi = "未知";
    if (resp.indexOf("OK") >= 0) {
      int start = resp.indexOf('\n');
      if (start >= 0) {
        int end = resp.indexOf('\n', start + 1);
        if (end < 0) end = resp.indexOf('\r', start + 1);
        if (end > start) {
          imsi = resp.substring(start + 1, end);
          imsi.trim();
          if (imsi == "OK" || imsi.length() < 10) imsi = "未知";
        }
      }
    }
    message += "<tr><td>IMSI</td><td>" + imsi + "</td></tr>";

    // 查询ICCID
    resp = sendATCommand("AT+ICCID", 2000);
    String iccid = "未知";
    if (resp.indexOf("+ICCID:") >= 0) {
      int idx = resp.indexOf("+ICCID:");
      String tmp = resp.substring(idx + 7);
      int endIdx = tmp.indexOf('\r');
      if (endIdx < 0) endIdx = tmp.indexOf('\n');
      if (endIdx > 0) iccid = tmp.substring(0, endIdx);
      iccid.trim();
    }
    message += "<tr><td>ICCID</td><td>" + iccid + "</td></tr>";

    // 查询本机号码 (如果SIM卡支持)
    resp = sendATCommand("AT+CNUM", 2000);
    String phoneNum = "未存储或不支持";
    if (resp.indexOf("+CNUM:") >= 0) {
      int idx = resp.indexOf(",\"");
      if (idx >= 0) {
        int endIdx = resp.indexOf("\"", idx + 2);
        if (endIdx > idx) {
          phoneNum = resp.substring(idx + 2, endIdx);
        }
      }
    }
    message += "<tr><td>本机号码</td><td>" + phoneNum + "</td></tr>";

    message += "</table>";
  }
  else if (type == "network") {
    // 网络状态查询
    success = true;
    message = "<table class='info-table'>";

    // 查询网络注册状态
    String resp = sendATCommand("AT+CEREG?", 2000);
    String regStatus = "未知";
    if (resp.indexOf("+CEREG:") >= 0) {
      int idx = resp.indexOf("+CEREG:");
      String tmp = resp.substring(idx + 7);
      int commaIdx = tmp.indexOf(',');
      if (commaIdx >= 0) {
        String stat = tmp.substring(commaIdx + 1, commaIdx + 2);
        int s = stat.toInt();
        switch(s) {
          case 0: regStatus = "未注册，未搜索"; break;
          case 1: regStatus = "已注册，本地网络"; break;
          case 2: regStatus = "未注册，正在搜索"; break;
          case 3: regStatus = "注册被拒绝"; break;
          case 4: regStatus = "未知"; break;
          case 5: regStatus = "已注册，漫游"; break;
          default: regStatus = "状态码: " + stat;
        }
      }
    }
    message += "<tr><td>网络注册</td><td>" + regStatus + "</td></tr>";

    // 查询运营商
    resp = sendATCommand("AT+COPS?", 2000);
    String oper = "未知";
    if (resp.indexOf("+COPS:") >= 0) {
      int idx = resp.indexOf(",\"");
      if (idx >= 0) {
        int endIdx = resp.indexOf("\"", idx + 2);
        if (endIdx > idx) {
          oper = resp.substring(idx + 2, endIdx);
        }
      }
    }
    message += "<tr><td>运营商</td><td>" + oper + "</td></tr>";

    // 查询PDP上下文激活状态
    resp = sendATCommand("AT+CGACT?", 2000);
    String pdpStatus = "未激活";
    if (resp.indexOf("+CGACT: 1,1") >= 0) {
      pdpStatus = "已激活";
    } else if (resp.indexOf("+CGACT:") >= 0) {
      pdpStatus = "未激活";
    }
    message += "<tr><td>数据连接</td><td>" + pdpStatus + "</td></tr>";

    // 查询APN
    resp = sendATCommand("AT+CGDCONT?", 2000);
    String apn = "未知";
    if (resp.indexOf("+CGDCONT:") >= 0) {
      int idx = resp.indexOf(",\"");
      if (idx >= 0) {
        idx = resp.indexOf(",\"", idx + 2);  // 跳过PDP类型
        if (idx >= 0) {
          int endIdx = resp.indexOf("\"", idx + 2);
          if (endIdx > idx) {
            apn = resp.substring(idx + 2, endIdx);
            if (apn.length() == 0) apn = "(自动)";
          }
        }
      }
    }
    message += "<tr><td>APN</td><td>" + apn + "</td></tr>";

    message += "</table>";
  }
  else if (type == "wifi") {
    // WiFi状态查询
    success = true;
    message = "<table class='info-table'>";

    // WiFi连接状态
    String wifiStatus = WiFi.isConnected() ? "已连接" : "未连接";
    message += "<tr><td>连接状态</td><td>" + wifiStatus + "</td></tr>";

    // SSID
    String ssid = WiFi.SSID();
    if (ssid.length() == 0) ssid = "未知";
    message += "<tr><td>当前SSID</td><td>" + ssid + "</td></tr>";

    // 信号强度 RSSI
    int rssi = WiFi.RSSI();
    String rssiStr = String(rssi) + " dBm";
    if (rssi >= -50) rssiStr += " (信号极好)";
    else if (rssi >= -60) rssiStr += " (信号很好)";
    else if (rssi >= -70) rssiStr += " (信号良好)";
    else if (rssi >= -80) rssiStr += " (信号一般)";
    else if (rssi >= -90) rssiStr += " (信号较弱)";
    else rssiStr += " (信号很差)";
    message += "<tr><td>信号强度 (RSSI)</td><td>" + rssiStr + "</td></tr>";

    // IP地址
    message += "<tr><td>IP地址</td><td>" + WiFi.localIP().toString() + "</td></tr>";

    // 网关
    message += "<tr><td>网关</td><td>" + WiFi.gatewayIP().toString() + "</td></tr>";

    // 子网掩码
    message += "<tr><td>子网掩码</td><td>" + WiFi.subnetMask().toString() + "</td></tr>";

    // DNS
    message += "<tr><td>DNS服务器</td><td>" + WiFi.dnsIP().toString() + "</td></tr>";

    // MAC地址
    message += "<tr><td>MAC地址</td><td>" + WiFi.macAddress() + "</td></tr>";

    // BSSID (路由器MAC)
    message += "<tr><td>路由器BSSID</td><td>" + WiFi.BSSIDstr() + "</td></tr>";

    // 信道
    message += "<tr><td>WiFi信道</td><td>" + String(WiFi.channel()) + "</td></tr>";

    message += "</table>";
  }
  else {
    message = "未知的查询类型";
  }

  json += "\"success\":" + String(success ? "true" : "false") + ",";
  json += "\"message\":\"" + jsonEscape(message) + "\"";
  json += "}";

  server.send(200, "application/json", json);
}

// 处理发送短信请求
void handleSendSms() {
  if (!authRequireCsrf()) return;
  if (!simManagerIsReady() || !simManagerSmsReady()) {
    server.send(409, "application/json",
                "{\"success\":false,\"message\":\"SIM 或短信服务尚未就绪\"}");
    return;
  }
  if (esimIsBusy()) {
    server.send(409, "application/json", "{\"success\":false,\"message\":\"eSIM切换中，无法发送短信\"}");
    return;
  }

  String phone = server.arg("phone");
  String content = server.arg("content");

  phone.trim();
  content.trim();

  bool success = false;
  String resultMsg = "";

  if (phone.length() == 0) {
    resultMsg = "错误：请输入目标号码";
  } else if (content.length() == 0) {
    resultMsg = "错误：请输入短信内容";
  } else {
    logCaptureLn(String("网页端发送短信请求"));
    logCaptureLn(String("目标号码: " + phone));
    logCaptureLn(String("短信内容: " + content));

    success = sendSMS(phone.c_str(), content.c_str());
    resultMsg = success ? "运营商已接收发送请求；这不代表对方已经收到" : "短信发送失败，请检查模组状态";
  }

  String json = "{\"success\":" + String(success ? "true" : "false") +
                ",\"message\":\"" + jsonEscape(resultMsg) + "\"}";
  server.send(200, "application/json", json);
}

// 处理Ping请求
void handlePing() {
  if (!authRequireCsrf()) return;
  if (esimIsBusy()) {
    server.send(409, "application/json", "{\"success\":false,\"message\":\"eSIM切换中，无法执行 Ping\"}");
    return;
  }
  if (!modemSupportsPdpContextControl()) {
    server.send(409, "application/json",
                "{\"success\":false,\"message\":\"当前 ML307Y 固件不安全支持 PDP 上下文开关，已禁用 Ping 流量测试\"}");
    return;
  }
  if (!requireModemRouteReady()) return;

  logCaptureLn(String("网页端发起Ping请求"));
  if (!modemAcquireExclusive()) {
    server.send(409, "application/json",
                "{\"success\":false,\"message\":\"模组正在处理其他通信，请稍后重试\"}");
    return;
  }

  // Pending UART data can contain SMS URCs. Always route it through the
  // shared dispatcher instead of discarding it before a diagnostic command.
  checkSerial1URC();

  // 激活PDP上下文（数据连接）
  logCaptureLn(String("激活数据连接(CGACT)..."));
  String activateResp = sendATCommand("AT+CGACT=1,1", 10000);
  logCaptureLn(String("CGACT响应: " + activateResp));

  // 检查激活是否成功（OK或已激活的情况）
  bool networkActivated = (activateResp.indexOf("OK") >= 0);
  if (!networkActivated) {
    logCaptureLn(String("数据连接激活失败，尝试继续执行..."));
  }

  checkSerial1URC();
  delay(500);  // 等待网络稳定

  // 发送MPING命令，ping 8.8.8.8，超时30秒，ping 1次
  Serial1.println("AT+MPING=\"8.8.8.8\",30,1");

  // 等待响应
  unsigned long start = millis();
  String resp = "";
  bool gotOK = false;
  bool gotError = false;
  bool gotPingResult = false;
  String pingResultMsg = "";

  // 等待最多35秒（30秒超时 + 5秒余量）
  while (millis() - start < 35000) {
    while (Serial1.available()) {
      char c = Serial1.read();
      resp += c;
      logCapture(String(c));  // 调试输出
      dispatchSerial1Byte(c, false);

      // 检查是否收到OK
      if (resp.indexOf("OK") >= 0 && !gotOK) {
        gotOK = true;
      }

      // 检查是否收到ERROR
      if (resp.indexOf("+CME ERROR") >= 0 || resp.indexOf("ERROR") >= 0) {
        gotError = true;
        pingResultMsg = "模组返回错误";
        break;
      }

      // 检查是否收到Ping结果URC
      // 成功格式: +MPING: 1,8.8.8.8,32,xxx,xxx
      // 失败格式: +MPING: 2 或其他
      int mpingIdx = resp.indexOf("+MPING:");
      if (mpingIdx >= 0) {
        // 找到换行符确定完整的一行
        int lineEnd = resp.indexOf('\n', mpingIdx);
        if (lineEnd >= 0) {
          String mpingLine = resp.substring(mpingIdx, lineEnd);
          mpingLine.trim();
          logCaptureLn(String("收到MPING结果: " + mpingLine));

          // 解析结果
          // +MPING: <result>[,<ip>,<packet_len>,<time>,<ttl>]
          int colonIdx = mpingLine.indexOf(':');
          if (colonIdx >= 0) {
            String params = mpingLine.substring(colonIdx + 1);
            params.trim();

            // 获取第一个参数（result）
            int commaIdx = params.indexOf(',');
            String resultStr;
            if (commaIdx >= 0) {
              resultStr = params.substring(0, commaIdx);
            } else {
              resultStr = params;
            }
            resultStr.trim();
            int result = resultStr.toInt();

            gotPingResult = true;

            // result=0或1都表示成功（不同模组可能返回不同值）
            // 如果有完整的响应参数（IP、时间等），也视为成功
            bool pingSuccess = (result == 0 || result == 1) || (params.indexOf(',') >= 0 && params.length() > 5);

            if (pingSuccess) {
              // 成功，解析详细信息
              // 格式: 0/1,"8.8.8.8",16,时间,TTL
              int idx1 = params.indexOf(',');
              if (idx1 >= 0) {
                String rest = params.substring(idx1 + 1);
                // 处理IP地址（可能带引号）
                String ip;
                int idx2;
                if (rest.startsWith("\"")) {
                  // 带引号的IP
                  int quoteEnd = rest.indexOf('\"', 1);
                  if (quoteEnd >= 0) {
                    ip = rest.substring(1, quoteEnd);
                    idx2 = rest.indexOf(',', quoteEnd);
                  } else {
                    idx2 = rest.indexOf(',');
                    ip = rest.substring(0, idx2);
                  }
                } else {
                  idx2 = rest.indexOf(',');
                  ip = rest.substring(0, idx2);
                }

                if (idx2 >= 0) {
                  rest = rest.substring(idx2 + 1);
                  int idx3 = rest.indexOf(',');  // packet_len后
                  if (idx3 >= 0) {
                    rest = rest.substring(idx3 + 1);
                    int idx4 = rest.indexOf(',');  // time后
                    String timeStr, ttlStr;
                    if (idx4 >= 0) {
                      timeStr = rest.substring(0, idx4);
                      ttlStr = rest.substring(idx4 + 1);
                    } else {
                      timeStr = rest;
                      ttlStr = "N/A";
                    }
                    timeStr.trim();
                    ttlStr.trim();
                    pingResultMsg = "目标: " + ip + ", 延迟: " + timeStr + "ms, TTL: " + ttlStr;
                  }
                }
              }
              if (pingResultMsg.length() == 0) {
                pingResultMsg = "Ping成功";
              }
            } else {
              // 失败
              pingResultMsg = "Ping超时或目标不可达 (错误码: " + String(result) + ")";
            }
            break;
          }
        }
      }
    }

    if (gotError || gotPingResult) break;
    server.handleClient();
  }

  logCaptureLn(String("\nPing操作完成"));

  // 关闭数据连接以节省流量
  logCaptureLn(String("关闭PDP上下文(CGACT=0)..."));
  String deactivateResp = sendATCommand("AT+CGACT=0,1", 5000);
  logCaptureLn(String("CGACT关闭响应: " + deactivateResp));
  modemReleaseExclusive();

  // 构建JSON响应
  String json = "{";
  if (gotPingResult && pingResultMsg.indexOf("延迟") >= 0) {
    json += "\"success\":true,";
    json += "\"message\":\"" + pingResultMsg + "\"";
  } else if (gotError) {
    json += "\"success\":false,";
    json += "\"message\":\"" + pingResultMsg + "\"";
  } else if (gotPingResult) {
    json += "\"success\":false,";
    json += "\"message\":\"" + pingResultMsg + "\"";
  } else {
    json += "\"success\":false,";
    json += "\"message\":\"操作超时，未收到Ping结果\"";
  }
  json += "}";

  server.send(200, "application/json", json);
}

namespace {

bool isSafeDiagHost(const String &host) {
  if (host.length() < 1 || host.length() > 63) return false;
  for (size_t i = 0; i < host.length(); ++i) {
    const char c = host[i];
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '-';
    if (!ok) return false;
  }
  return true;
}

bool looksLikeIpLiteral(const String &token) {
  if (token.length() < 3) return false;
  if (token == "0.0.0.0" || token == "::" || token == "0:0:0:0:0:0:0:0") return false;
  int dots = 0;
  int colons = 0;
  for (size_t i = 0; i < token.length(); ++i) {
    const char c = token[i];
    if (c == '.') {
      ++dots;
    } else if (c == ':') {
      ++colons;
    } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
      return false;
    }
  }
  if (dots == 3 && colons == 0) return true;
  if (colons >= 2) return true;
  return false;
}

String stripQuotesTrim(String value) {
  value.trim();
  if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
    value = value.substring(1, value.length() - 1);
  }
  value.trim();
  return value;
}

// Wait for an async URC line matching `urcPrefix` after issuing `cmd`.
// Does NOT touch CGACT; calls server.handleClient() and feeds URC dispatcher.
bool runAsyncAtUrc(const String &cmd, const char *urcPrefix, unsigned long timeoutMs,
                   String &urcLine, bool &immediateError) {
  urcLine = "";
  immediateError = false;
  checkSerial1URC();
  Serial1.println(cmd);

  unsigned long start = millis();
  String resp;
  resp.reserve(256);
  while (millis() - start < timeoutMs) {
    bool received = false;
    while (Serial1.available()) {
      received = true;
      const char c = static_cast<char>(Serial1.read());
      resp += c;
      dispatchSerial1Byte(c, false);

      int idx = resp.indexOf(urcPrefix);
      if (idx >= 0) {
        int end = resp.indexOf('\n', idx);
        if (end >= 0) {
          urcLine = resp.substring(idx, end);
          urcLine.trim();
          return true;
        }
      }
      if (resp.indexOf("\nERROR") >= 0 || resp.indexOf("\rERROR") >= 0 ||
          resp.startsWith("ERROR") || resp.indexOf("+CME ERROR") >= 0) {
        immediateError = true;
        return false;
      }
    }
    server.handleClient();
    if (!received) delay(2);
  }
  int idx = resp.indexOf(urcPrefix);
  if (idx >= 0) {
    urcLine = resp.substring(idx);
    urcLine.trim();
    return true;
  }
  return false;
}

String parseFirstIpFromCsv(const String &text) {
  int pos = 0;
  String found;
  while (pos <= static_cast<int>(text.length())) {
    int comma = text.indexOf(',', pos);
    if (comma < 0) comma = text.length();
    String token = stripQuotesTrim(text.substring(pos, comma));
    if (looksLikeIpLiteral(token)) {
      if (found.length()) found += ", ";
      found += token;
    }
    if (comma >= static_cast<int>(text.length())) break;
    pos = comma + 1;
  }
  return found;
}

}  // namespace

String runCellularDataCheckJson(String pingTarget, String dnsHost) {
  pingTarget.trim();
  dnsHost.trim();
  if (!pingTarget.length()) pingTarget = "8.8.8.8";
  if (!dnsHost.length()) dnsHost = "dns.google";
  if (!isSafeDiagHost(pingTarget) || !isSafeDiagHost(dnsHost)) {
    return "{\"ok\":false,\"message\":\"Ping 目标或 DNS 域名格式无效\"}";
  }
  if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
      smsStoredMessageIsBusy() || otaManagerBusy()) {
    return "{\"ok\":false,\"message\":\"设备正在处理其他蜂窝或维护任务，请稍后重试\"}";
  }
  if (!modemAcquireExclusive()) {
    return "{\"ok\":false,\"message\":\"模组忙，请稍后重试\"}";
  }

  logCaptureLn(String("开始数据联网检测（安全模式，不操作 CGACT）: DNS=") + dnsHost + ", Ping=" + pingTarget);

  // 1. Network registration (AT+CEREG?)
  int regCode = -1;
  String regText = "未知";
  String resp = sendATCommand("AT+CEREG?", 2000);
  int pos = resp.indexOf("+CEREG:");
  if (pos >= 0) {
    int lineEnd = resp.indexOf('\n', pos);
    if (lineEnd < 0) lineEnd = resp.length();
    String fields = resp.substring(pos + 7, lineEnd);
    fields.trim();
    int comma = fields.indexOf(',');
    String statStr = comma >= 0 ? fields.substring(comma + 1) : fields;
    int nextComma = statStr.indexOf(',');
    if (nextComma >= 0) statStr = statStr.substring(0, nextComma);
    statStr.trim();
    if (statStr.length() && isDigit(statStr[0])) {
      regCode = statStr.toInt();
      switch (regCode) {
        case 0: regText = "未注册"; break;
        case 1: regText = "已注册，本地网络"; break;
        case 2: regText = "正在搜索网络"; break;
        case 3: regText = "注册被拒绝"; break;
        case 4: regText = "未知状态"; break;
        case 5: regText = "已注册，漫游"; break;
        default: regText = "状态码 " + String(regCode); break;
      }
    }
  }
  const bool registered = (regCode == 1 || regCode == 5);

  // 2. Packet domain attach state (AT+CGATT?)
  int cgattVal = -1;
  resp = sendATCommand("AT+CGATT?", 2000);
  pos = resp.indexOf("+CGATT:");
  if (pos >= 0) {
    int lineEnd = resp.indexOf('\n', pos);
    if (lineEnd < 0) lineEnd = resp.length();
    String val = resp.substring(pos + 7, lineEnd);
    val.trim();
    if (val.length() && isDigit(val[0])) {
      cgattVal = val.toInt();
    }
  }
  const bool attached = (cgattVal == 1);
  const String cgattText = cgattVal == 1 ? "已附着 (1)" : (cgattVal == 0 ? "未附着 (0)" : "未知");

  // 3. PDP type & APN (AT+CGDCONT?)
  String pdpType = "";
  String apn = "";
  resp = sendATCommand("AT+CGDCONT?", 2000);
  int searchFrom = 0;
  while (searchFrom < static_cast<int>(resp.length())) {
    int marker = resp.indexOf("+CGDCONT:", searchFrom);
    if (marker < 0) break;
    int lineEnd = resp.indexOf('\n', marker);
    if (lineEnd < 0) lineEnd = resp.length();
    String line = resp.substring(marker + 9, lineEnd);
    line.trim();
    int c1 = line.indexOf(',');
    int c2 = c1 >= 0 ? line.indexOf(',', c1 + 1) : -1;
    int c3 = c2 >= 0 ? line.indexOf(',', c2 + 1) : -1;
    if (c1 > 0 && c2 > c1) {
      int cid = line.substring(0, c1).toInt();
      String candType = stripQuotesTrim(line.substring(c1 + 1, c2));
      String candApn = stripQuotesTrim(c3 >= 0 ? line.substring(c2 + 1, c3) : line.substring(c2 + 1));
      if (!pdpType.length() || cid == 1) {
        pdpType = candType;
        apn = candApn;
        if (cid == 1) break;
      }
    }
    searchFrom = lineEnd + 1;
  }
  if (!apn.length()) apn = "(自动)";
  if (!pdpType.length()) pdpType = "未知";

  // 4. Assigned cellular IP (AT+CGPADDR / AT+CGPADDR=1)
  String ip;
  resp = sendATCommand("AT+CGPADDR", 2000);
  if (resp.indexOf("+CGPADDR:") < 0) {
    resp = sendATCommand("AT+CGPADDR=1", 2000);
  }
  searchFrom = 0;
  while (searchFrom < static_cast<int>(resp.length())) {
    int marker = resp.indexOf("+CGPADDR:", searchFrom);
    if (marker < 0) break;
    int lineEnd = resp.indexOf('\n', marker);
    if (lineEnd < 0) lineEnd = resp.length();
    String line = resp.substring(marker + 9, lineEnd);
    line.trim();
    int c1 = line.indexOf(',');
    if (c1 >= 0) {
      String parsed = parseFirstIpFromCsv(line.substring(c1 + 1));
      if (parsed.length()) {
        if (ip.length()) ip += "; ";
        ip += parsed;
      }
    }
    searchFrom = lineEnd + 1;
  }

  // 5. DNS lookup & Ping connectivity (ONLY when attached or IP present; never touches CGACT)
  bool dnsTested = false;
  bool dnsOk = false;
  String dnsResult = "未附着数据网或未分配 IP，已跳过";

  bool pingTested = false;
  bool pingOk = false;
  int pingLatencyMs = -1;
  int pingTtl = -1;
  String pingResult = "未附着数据网或未分配 IP，已跳过";

  if (attached || ip.length() > 0) {
    // 5a. DNS via AT+MDNSGIP
    dnsTested = true;
    String urcLine;
    bool immErr = false;
    bool gotUrc = runAsyncAtUrc("AT+MDNSGIP=\"" + dnsHost + "\"", "+MDNSGIP:", 10000, urcLine, immErr);
    if (!gotUrc && immErr) {
      gotUrc = runAsyncAtUrc("AT+MDNSGIP=1,\"" + dnsHost + "\"", "+MDNSGIP:", 10000, urcLine, immErr);
    }
    if (gotUrc) {
      int colon = urcLine.indexOf(':');
      String params = colon >= 0 ? urcLine.substring(colon + 1) : urcLine;
      String resolvedIps = parseFirstIpFromCsv(params);
      if (resolvedIps.length()) {
        dnsOk = true;
        dnsResult = resolvedIps;
      } else {
        dnsResult = "解析失败 (" + urcLine + ")";
      }
    } else if (immErr) {
      dnsResult = "当前模组不支持 AT+MDNSGIP 或数据承载未就绪";
    } else {
      dnsResult = "DNS 查询超时";
    }

    // 5b. Ping via AT+MPING (no CGACT toggle!)
    pingTested = true;
    urcLine = "";
    immErr = false;
    gotUrc = runAsyncAtUrc("AT+MPING=\"" + pingTarget + "\",10,1", "+MPING:", 12000, urcLine, immErr);
    if (!gotUrc && immErr) {
      gotUrc = runAsyncAtUrc("AT+MPING=1,\"" + pingTarget + "\",10,1", "+MPING:", 12000, urcLine, immErr);
    }
    if (gotUrc) {
      int colon = urcLine.indexOf(':');
      String params = colon >= 0 ? urcLine.substring(colon + 1) : urcLine;
      params.trim();
      int c1 = params.indexOf(',');
      if (c1 > 0) {
        int code = params.substring(0, c1).toInt();
        String rest = params.substring(c1 + 1);
        int c2 = rest.indexOf(',');
        int c3 = c2 >= 0 ? rest.indexOf(',', c2 + 1) : -1;
        int c4 = c3 >= 0 ? rest.indexOf(',', c3 + 1) : -1;
        String replyIp = c2 >= 0 ? stripQuotesTrim(rest.substring(0, c2)) : stripQuotesTrim(rest);
        if ((code == 0 || code == 1) && looksLikeIpLiteral(replyIp)) {
          pingOk = true;
          if (c3 >= 0) {
            String latStr = c4 >= 0 ? rest.substring(c3 + 1, c4) : rest.substring(c3 + 1);
            latStr.trim();
            if (latStr.length() && isDigit(latStr[0])) pingLatencyMs = latStr.toInt();
          }
          if (c4 >= 0) {
            String ttlStr = rest.substring(c4 + 1);
            ttlStr.trim();
            if (ttlStr.length() && isDigit(ttlStr[0])) pingTtl = ttlStr.toInt();
          }
          pingResult = "目标 " + replyIp;
          if (pingLatencyMs >= 0) pingResult += " · 延迟 " + String(pingLatencyMs) + " ms";
          if (pingTtl >= 0) pingResult += " · TTL " + String(pingTtl);
        } else {
          pingResult = "Ping 失败 (" + urcLine + ")";
        }
      } else {
        pingResult = "Ping 超时或不可达 (" + urcLine + ")";
      }
    } else if (immErr) {
      pingResult = "模组拒绝 AT+MPING 或数据承载未就绪";
    } else {
      pingResult = "Ping 超时，未收到回包";
    }
  }

  modemReleaseExclusive();

  String summary = "蜂窝注册: " + regText +
                   "\nCGATT 附着: " + cgattText +
                   "\nAPN / PDP: " + apn + " (" + pdpType + ")" +
                   "\n蜂窝 IP: " + (ip.length() ? ip : String("未分配")) +
                   "\nDNS (" + dnsHost + "): " + dnsResult +
                   "\nPing (" + pingTarget + "): " + pingResult +
                   "\n安全提示: 全程未操作 CGACT 开关";

  logCaptureLn(String("数据联网检测完成: CGATT=") + cgattText + ", IP=" +
               (ip.length() ? ip : String("无")) + ", DNS=" + (dnsOk ? "OK" : "FAIL") +
               ", Ping=" + (pingOk ? "OK" : "FAIL"));

  String json;
  json.reserve(900);
  json = "{\"ok\":true,\"modemFamily\":\"" + jsonEscape(detectedModemFamily) +
         "\",\"cgactTouched\":false,\"registered\":" + String(registered ? "true" : "false") +
         ",\"registrationCode\":" + String(regCode) +
         ",\"registration\":\"" + jsonEscape(regText) +
         "\",\"cgatt\":" + String(attached ? "true" : "false") +
         ",\"cgattCode\":" + String(cgattVal) +
         ",\"cgattText\":\"" + jsonEscape(cgattText) +
         "\",\"pdpType\":\"" + jsonEscape(pdpType) +
         "\",\"apn\":\"" + jsonEscape(apn) +
         "\",\"ip\":\"" + jsonEscape(ip) +
         "\",\"dns\":{\"tested\":" + String(dnsTested ? "true" : "false") +
         ",\"ok\":" + String(dnsOk ? "true" : "false") +
         ",\"host\":\"" + jsonEscape(dnsHost) +
         "\",\"result\":\"" + jsonEscape(dnsResult) +
         "\"},\"ping\":{\"tested\":" + String(pingTested ? "true" : "false") +
         ",\"ok\":" + String(pingOk ? "true" : "false") +
         ",\"target\":\"" + jsonEscape(pingTarget) +
         "\",\"latencyMs\":" + String(pingLatencyMs) +
         ",\"ttl\":" + String(pingTtl) +
         ",\"result\":\"" + jsonEscape(pingResult) +
         "\"},\"message\":\"" + jsonEscape(summary) + "\"}";
  return json;
}

void handleApiDataCheck() {
  if (!authRequireCsrf()) return;
  String pingTarget = server.arg("pingTarget");
  String dnsHost = server.arg("dnsHost");
  String json = runCellularDataCheckJson(pingTarget, dnsHost);
  const bool ok = json.startsWith("{\"ok\":true");
  sendJsonResponse(ok ? 200 : 409, json);
}






// 处理日志查询请求 — 返回环形缓冲区中的日志行
void handleLog() {
  if (!checkAuth()) return;

  String json = "[";
  int total = logBufCount;
  int start = total < LOG_BUF_SIZE ? 0 : logBufIdx;
  for (int i = 0; i < total; i++) {
    int pos = (start + i) % LOG_BUF_SIZE;
    if (i > 0) json += ",";
    json += "\"" + jsonEscape(logBuffer[pos]) + "\"";
  }
  json += "]";
  server.send(200, "application/json", json);
}

// 模组控制命令
void handleModem() {
  if (!authRequireCsrf()) return;
  if (esimIsBusy()) {
    server.send(409, "application/json", "{\"success\":false,\"message\":\"eSIM切换中，模组操作已锁定\"}");
    return;
  }
  if (!requireModemRouteReady()) return;

  // 防止重入：modemInit() 内部会调 server.handleClient()，
  // 若浏览器超时重试会导致嵌套调用，最终拖垮 WiFi
  static bool busy = false;
  if (busy) {
    server.send(429, "application/json", "{\"success\":false,\"message\":\"模组正忙，请稍后重试\"}");
    return;
  }
  busy = true;

  String action = server.arg("action");
  if ((action == "restart" || action == "hardreset") && !requirePostMethod()) return;
  String json = "{";
  bool success = false;
  String message = "";

  if (action == "restart") {
    // AT 软重启 — 先响应浏览器再初始化，防止浏览器超时重试
    logCaptureLn(String("网页端请求软重启模组..."));
    server.send(200, "application/json", "{\"success\":true,\"message\":\"正在软重启模组，请等待约 15 秒后刷新页面\"}");
    String resp = sendATCommand("AT+CFUN=1,1", 15000);
    success = (resp.indexOf("OK") >= 0);
    message = success ? "模组软重启成功" : "软重启失败";
    logCaptureLn(String(message + ": " + resp));
    if (success) modemInit();
    busy = false;
    return;
  }
  else if (action == "hardreset") {
    // EN 引脚断电重启（内部已调用 modemInit()）
    logCaptureLn(String("网页端请求硬重启模组..."));
    server.send(200, "application/json", "{\"success\":true,\"message\":\"正在重新上电识别 SIM，请等待约 30–60 秒\"}");
    resetModule();
    busy = false;
    return;
  }
  else if (action == "signal") {
    logCaptureLn(String("网页端查询信号: AT+CSQ"));
    String resp = sendATCommand("AT+CSQ", 3000);
    int csqIdx = resp.indexOf("+CSQ:");
    if (csqIdx >= 0) {
      String csqLine = resp.substring(csqIdx);
      csqLine = csqLine.substring(0, csqLine.indexOf('\n'));
      csqLine.trim();
      int commaIdx = csqLine.indexOf(',');
      if (commaIdx >= 0) {
        int rssi = csqLine.substring(csqLine.indexOf(':') + 1, commaIdx).toInt();
        int ber = csqLine.substring(commaIdx + 1).toInt();
        if (rssi == 99) {
          message = "RSSI: 未知, CSQ: 99, BER: " + String(ber);
        } else {
          int dbm = -113 + rssi * 2;
          String quality;
          if (rssi >= 19) quality = "优秀";
          else if (rssi >= 14) quality = "良好";
          else if (rssi >= 10) quality = "一般";
          else if (rssi >= 5) quality = "较差";
          else quality = "很差";
          message = "RSSI: " + String(dbm) + " dBm (" + quality +
                    "), CSQ: " + String(rssi) + ", BER: " + String(ber);
        }
        success = true;
      }
    }
    if (!success) message = "无法获取信号: " + resp;
  }
  else if (action == "operator") {
    logCaptureLn(String("网页端查询运营商: AT+COPS?"));
    String resp = sendATCommand("AT+COPS?", 5000);
    int copsIdx = resp.indexOf("+COPS:");
    if (copsIdx >= 0) {
      String copsLine = resp.substring(copsIdx);
      copsLine = copsLine.substring(0, copsLine.indexOf('\n'));
      copsLine.trim();
      int q1 = copsLine.indexOf('"');
      int q2 = copsLine.indexOf('"', q1 + 1);
      if (q1 >= 0 && q2 >= 0) {
        message = copsLine.substring(q1 + 1, q2);
        success = true;
      } else {
        message = copsLine;
        success = true;
      }
    }
    if (!success) message = "无法获取运营商: " + resp;
  }
  else if (action == "imei") {
    logCaptureLn(String("网页端查询IMEI: AT+GSN"));
    String resp = sendATCommand("AT+GSN", 3000);
    resp.trim();
    int okIdx = resp.lastIndexOf("OK");
    if (okIdx > 0) resp = resp.substring(0, okIdx);
    int gsnIdx = resp.indexOf("AT+GSN");
    if (gsnIdx >= 0) resp = resp.substring(gsnIdx + 6);
    resp.trim();
    if (resp.length() > 0) {
      message = resp;
      success = true;
    } else {
      message = "无法获取 IMEI";
    }
  }
  else {
    message = "未知操作: " + action;
  }

  json += "\"success\":" + String(success ? "true" : "false") + ",";
  json += "\"message\":\"" + jsonEscape(message) + "\"";
  json += "}";
  busy = false;
  server.send(200, "application/json", json);
}

// WiFi 重启
void handleWifi() {
  if (!authRequireCsrf()) return;

  static bool busy = false;
  if (busy) {
    server.send(429, "application/json", "{\"success\":false,\"message\":\"WiFi正忙，请稍后重试\"}");
    return;
  }
  busy = true;

  String action = server.arg("action");
  if (action == "restart") {
    logCaptureLn(String("网页端请求重启WiFi..."));
    server.send(200, "application/json", "{\"success\":true,\"message\":\"WiFi 正在重启，请等待约 15 秒后刷新页面\"}");
    if (wifiConnectAll()) {
      logCaptureLn(String("WiFi 重连成功, IP: " + WiFi.localIP().toString()));
    } else {
      logCaptureLn(String("WiFi 重连失败，将在后台持续尝试"));
    }
  } else {
    server.send(200, "application/json", "{\"success\":false,\"message\":\"未知操作\"}");
  }
  busy = false;
}
