#include "factory_serial.h"

#include "esim_download.h"
#include "esim_manager.h"
#include "globals.h"
#include "modem.h"
#include "operator_manager.h"
#include "ota_manager.h"
#include "sim_manager.h"
#include "sms_process.h"
#include "web_handlers.h"

#include <esp_ota_ops.h>
#include <strings.h>

namespace {

constexpr size_t FACTORY_LINE_CAPACITY = 1152;
constexpr size_t LEGACY_LINE_CAPACITY = 160;
char serialInput[FACTORY_LINE_CAPACITY];
size_t serialInputLength = 0;
unsigned long serialInputAt = 0;
bool discardFactoryLine = false;

String jsonEscapeFactory(const String& value) {
  String result;
  result.reserve(value.length() + 8);
  for (size_t i = 0; i < value.length(); ++i) {
    const char c = value.charAt(i);
    if (c == '\\' || c == '"') {
      result += '\\';
      result += c;
    } else if (c == '\n') {
      result += "\\n";
    } else if (c == '\r') {
      result += "\\r";
    } else if (static_cast<uint8_t>(c) >= 0x20) {
      result += c;
    }
  }
  return result;
}

String chipId() {
  const uint64_t mac = ESP.getEfuseMac();
  char value[13];
  snprintf(value, sizeof(value), "%04X%08X",
           static_cast<unsigned>((mac >> 32) & 0xFFFF),
           static_cast<unsigned>(mac & 0xFFFFFFFF));
  return String(value);
}

void printFactoryStatus() {
  const esp_partition_t *running = esp_ota_get_running_partition();
  esp_ota_img_states_t imageState;
  const int otaState = running && esp_ota_get_state_partition(running, &imageState) == ESP_OK
                           ? static_cast<int>(imageState) : -1;
  const String json =
      String("{\"protocol\":1,\"firmware\":\"") + FIRMWARE_VERSION +
      "\",\"chip\":{\"model\":\"" + jsonEscapeFactory(ESP.getChipModel()) +
      "\",\"revision\":" + String(ESP.getChipRevision()) +
      ",\"id\":\"" + chipId() + "\",\"flashBytes\":" + String(ESP.getFlashChipSize()) +
      ",\"heap\":" + String(ESP.getFreeHeap()) + "},\"ota\":{\"supported\":" +
      String(otaManagerSupported() ? "true" : "false") +
      ",\"partitionSize\":" + String(otaManagerPartitionSize()) +
      ",\"runningPartition\":\"" + jsonEscapeFactory(otaManagerRunningPartition()) +
      "\",\"imageState\":" + String(otaState) + "},\"modem\":{\"supported\":" +
      String(modemModelSupported() ? "true" : "false") +
      ",\"family\":\"" + jsonEscapeFactory(detectedModemFamily) +
      "\",\"model\":\"" + jsonEscapeFactory(detectedModemModel) +
      "\",\"manufacturer\":\"" + jsonEscapeFactory(detectedModemManufacturer) +
      "\",\"firmware\":\"" + jsonEscapeFactory(detectedModemFirmware) +
      "\",\"smsMode\":\"" + jsonEscapeFactory(modemSmsDeliveryMode()) +
      "\",\"registered\":" + String(modemReady ? "true" : "false") +
      "},\"sim\":{\"known\":" + String(simManagerIsKnown() ? "true" : "false") +
      ",\"present\":" + String(simManagerIsPresent() ? "true" : "false") +
      ",\"ready\":" + String(simManagerIsReady() ? "true" : "false") +
      ",\"smsReady\":" + String(simManagerSmsReady() ? "true" : "false") +
      ",\"smsAvailable\":" +
      String((simManagerSmsReady() && !modemSmsCarrierBlocked()) ? "true" : "false") +
      ",\"smsCarrierSupport\":\"" +
      String(modemSmsCarrierSupportName()) + "\"" +
      ",\"type\":\"" + jsonEscapeFactory(esimModeName()) +
      "\",\"iccidTail\":\"" + jsonEscapeFactory(simManagerIccidTail()) +
      "\",\"homePlmn\":\"" + jsonEscapeFactory(simManagerHomePlmn()) +
      "\"},\"network\":{\"operator\":\"" + jsonEscapeFactory(operatorCurrentLabel()) +
      "\",\"plmn\":\"" + jsonEscapeFactory(operatorCurrentNumeric()) +
      "\",\"act\":\"" + jsonEscapeFactory(operatorCurrentActName()) +
      "\",\"registrationCode\":" + String(simManagerRegistrationStatus()) + "}}";
  Serial.print("@@FACTORY:");
  Serial.println(json);
}

void printFactoryEsimProbe() {
  if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
      smsStoredMessageIsBusy() || modemIsBusy()) {
    Serial.println("@@ESIM_PROBE:{\"eidReadable\":false,\"profilesReadable\":false,\"error\":\"模组忙，请稍后重试\"}");
    return;
  }
  String error;
  esimManagerResetCapability();
  const String eid = esimGetEid(error, true);
  const bool eidReadable = eid.length() == 32;
  const bool profilesReadable = eidReadable && esimRefreshProfiles(error, true);
  const String json = String("{\"eidReadable\":") + (eidReadable ? "true" : "false") +
      ",\"eid\":\"" + jsonEscapeFactory(eid) + "\"" +
      ",\"profilesReadable\":" + (profilesReadable ? "true" : "false") +
      ",\"wifiConnected\":" + (WiFi.isConnected() ? "true" : "false") +
      ",\"clockReady\":" + (time(nullptr) >= 1704067200 ? "true" : "false") +
      ",\"error\":\"" + jsonEscapeFactory(error) + "\"}";
  Serial.print("@@ESIM_PROBE:");
  Serial.println(json);
}

void printEsimDownloadReply(const String &json) {
  Serial.print("@@ESIM_DL:");
  Serial.println(json);
}

void handleFactoryEsim(String command) {
  command.trim();
  if (!command.length()) {
    printFactoryEsimProbe();
    return;
  }
  if (command.equalsIgnoreCase("STATUS")) {
    printEsimDownloadReply(esimDownloadJson());
    return;
  }
  if (command.equalsIgnoreCase("PROFILES")) {
    if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
        smsStoredMessageIsBusy() || modemIsBusy()) {
      Serial.println("@@ESIM_PROFILES:{\"ok\":false,\"message\":\"模组忙，请稍后重试\"}");
      return;
    }
    String error;
    esimManagerResetCapability();
    esimRefreshProfiles(error, true);
    Serial.print("@@ESIM_PROFILES:");
    Serial.println(esimProfilesJson());
    return;
  }
  if (command.substring(0, 7).equalsIgnoreCase("DELETE ")) {
    String target = command.substring(7);
    target.trim();
    if (!target.length()) {
      Serial.println("@@ESIM_DELETE:{\"ok\":false,\"message\":\"请提供要删除的 Profile ID 或 ICCID\"}");
      return;
    }
    if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
        smsStoredMessageIsBusy() || modemIsBusy()) {
      Serial.println("@@ESIM_DELETE:{\"ok\":false,\"message\":\"模组忙，请稍后重试\"}");
      return;
    }
    String message;
    const bool ok = esimDeleteProfile(target, message);
    Serial.print("@@ESIM_DELETE:");
    Serial.println(String("{\"ok\":") + (ok ? "true" : "false") +
                   ",\"id\":\"" + jsonEscapeFactory(target) +
                   "\",\"message\":\"" + jsonEscapeFactory(message) + "\"}");
    return;
  }
  if (command.substring(0, 9).equalsIgnoreCase("DOWNLOAD ")) {
    String rest = command.substring(9);
    rest.trim();
    String activation = rest;
    String confirmation;
    const int space = rest.indexOf(' ');
    if (space > 0) {
      activation = rest.substring(0, space);
      confirmation = rest.substring(space + 1);
      confirmation.trim();
    }
    String error;
    if (!esimStartDownload(activation, confirmation, error)) {
      printEsimDownloadReply("{\"ok\":false,\"active\":false,\"done\":true,\"installed\":false,\"message\":\"" +
                             jsonEscapeFactory(error) + "\"}");
      return;
    }
    printEsimDownloadReply(esimDownloadJson());
    return;
  }
  printEsimDownloadReply("{\"ok\":false,\"message\":\"未知的 ESIM 命令\"}");
}

void printWifiReply(const String &json) {
  Serial.print("@@WIFI:");
  Serial.println(json);
}

void printWifiError(const String &message) {
  printWifiReply("{\"ok\":false,\"message\":\"" + jsonEscapeFactory(message) + "\"}");
}

int hexDigit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

bool decodeWifiField(const String &hex, size_t maxBytes, String &value) {
  if (!hex.length() || hex.length() % 2 || hex.length() / 2 > maxBytes ||
      !value.reserve(hex.length() / 2)) return false;
  for (size_t i = 0; i < hex.length(); i += 2) {
    int high = hexDigit(hex[i]);
    int low = hexDigit(hex[i + 1]);
    if (high < 0 || low < 0 || (high == 0 && low == 0)) return false;
    if (!value.concat(static_cast<char>((high << 4) | low))) return false;
  }
  return true;
}

void handleFactoryWifi(String command) {
  command.trim();
  if (command.equalsIgnoreCase("STATUS")) {
    const bool connected = WiFi.isConnected();
    const bool ap = wifiProvisioningMode();
    printWifiReply(String("{\"ok\":true,\"mode\":") + String(static_cast<int>(WiFi.getMode())) +
                   ",\"connected\":" + (connected ? "true" : "false") + ",\"ip\":\"" +
                   WiFi.localIP().toString() + "\",\"ap\":" + (ap ? "true" : "false") +
                   ",\"apIp\":\"" + WiFi.softAPIP().toString() + "\",\"apClients\":" +
                   String(ap ? WiFi.softAPgetStationNum() : 0) + ",\"job\":" + wifiConnectionTestJson() + "}");
    return;
  }
  if (command.equalsIgnoreCase("SCAN STATUS")) {
    printWifiReply(wifiScanStatusJson());
    return;
  }
  String message;
  if (command.equalsIgnoreCase("SCAN")) {
    if (wifiStartScan(message)) printWifiReply(wifiScanStatusJson());
    else printWifiError(message);
    return;
  }
  if (command.startsWith("RETRY ")) {
    String ssid;
    if (!decodeWifiField(command.substring(6), 32, ssid)) {
      printWifiError("WiFi 名称格式无效");
    } else if (wifiRetrySavedNetwork(ssid, message)) {
      printWifiReply(wifiConnectionTestJson());
    } else {
      printWifiError(message);
    }
    return;
  }
  const bool legacy = command.startsWith("LEGACY ");
  const bool trace = legacy || command.startsWith("TRACE ");
  const int fieldStart = legacy ? 7 : (trace ? 6 : (command.startsWith("CONNECT ") ? 8 : -1));
  if (fieldStart < 0) {
    printWifiError("未知的 USB 配网命令");
    return;
  }
  int separator = command.indexOf(' ', fieldStart);
  String ssid, pass;
  if (separator < 0 || !decodeWifiField(command.substring(fieldStart, separator), 32, ssid)) {
    printWifiError("WiFi 名称格式无效");
    return;
  }
  String passHex = command.substring(separator + 1);
  if (passHex != "-" && !decodeWifiField(passHex, 64, pass)) {
    printWifiError("WiFi 密码格式无效");
    return;
  }
  bool started = trace ? wifiStartUsbWifiTrace(ssid, pass, legacy, message)
                       : wifiStartConnectionTest(ssid, pass, message, true);
  if (!started) {
    printWifiError(message);
    return;
  }
  printWifiReply(wifiConnectionTestJson());
}

void handleLine() {
  String line(serialInput, serialInputLength);
  line.trim();
  serialInputLength = 0;
  if (!line.length()) return;
  if (line.equalsIgnoreCase("FACTORY STATUS") || line.equalsIgnoreCase("FACTORY?")) {
    printFactoryStatus();
    return;
  }
  if (line.equalsIgnoreCase("FACTORY ESIM")) {
    handleFactoryEsim("");
    return;
  }
  if (line.substring(0, 13).equalsIgnoreCase("FACTORY ESIM ")) {
    handleFactoryEsim(line.substring(13));
    return;
  }
  if (line.equalsIgnoreCase("FACTORY MODEM RESET")) {
    if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
        smsStoredMessageIsBusy() || modemIsBusy()) {
      Serial.println("@@MODEM_RESET:{\"ok\":false,\"message\":\"模组忙\"}");
    } else {
      resetModule();
      Serial.println("@@MODEM_RESET:{\"ok\":true}");
    }
    return;
  }
  if (line.equalsIgnoreCase("FACTORY DATA CHECK")) {
    const String json = runCellularDataCheckJson();
    Serial.print("@@DATA_CHECK:");
    Serial.println(json);
    return;
  }
  if (line.substring(0, 12).equalsIgnoreCase("FACTORY WIFI")) {
    handleFactoryWifi(line.substring(12));
    return;
  }
  if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
      smsStoredMessageIsBusy() || modemIsBusy()) {
    return;
  }
  // Compatibility with the original firmware's USB-to-modem AT bridge.
  Serial1.print(line);
  Serial1.print("\r\n");
}

bool reservedFactoryPrefix() {
  if (!serialInputLength) return false;
  size_t first = 0;
  while (first < serialInputLength && (serialInput[first] == ' ' || serialInput[first] == '\t')) ++first;
  return strncasecmp(serialInput + first, "FACTORY ",
      min(serialInputLength - first, sizeof("FACTORY ") - 1)) == 0;
}

void discardIncompleteFactoryCommand() {
  serialInputLength = 0;
  discardFactoryLine = true;
}

void flushPartialAsPassthrough() {
  if (!serialInputLength) return;
  Serial1.write(reinterpret_cast<const uint8_t*>(serialInput), serialInputLength);
  serialInputLength = 0;
}

}  // namespace

void factorySerialLoop() {
  while (Serial.available()) {
    const char c = static_cast<char>(Serial.read());
    serialInputAt = millis();
    if (c == '\r' || c == '\n') {
      if (!discardFactoryLine) handleLine();
      discardFactoryLine = false;
    } else if (discardFactoryLine) {
      continue;
    } else if (serialInputLength + 1 < (reservedFactoryPrefix() ? FACTORY_LINE_CAPACITY : LEGACY_LINE_CAPACITY)) {
      serialInput[serialInputLength++] = c;
      serialInput[serialInputLength] = '\0';
    } else if (reservedFactoryPrefix()) {
      discardIncompleteFactoryCommand();
    } else {
      flushPartialAsPassthrough();
      Serial1.write(c);
    }
  }
  // Interactive serial tools may send characters without a line ending.
  if (serialInputLength && millis() - serialInputAt > 250) {
    if (reservedFactoryPrefix()) discardIncompleteFactoryCommand();
    else flushPartialAsPassthrough();
  }
}
