#include "esim_download.h"

#include "esim_manager.h"
#include "globals.h"
#include "modem.h"
#include "operator_manager.h"
#include "ota_manager.h"
#include "push.h"
#include "sim_manager.h"
#include "sms_process.h"
#include "sms_store.h"
#include "web_handlers.h"

#include <HTTPClient.h>
#include <LittleFS.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/x509_crt.h>
#include <utility>

extern "C" {
#include "src/sgp22/es9p.h"
#include "src/sgp22/hexutil.h"

static int gsmaCertExtCallback(void *, mbedtls_x509_crt const *,
                               mbedtls_x509_buf const *oid, int critical,
                               const unsigned char *, const unsigned char *) {
  // GSMA SGP.22 RSP2 Root CI certificates mark Certificate Policies (OID 2.5.29.32,
  // DER bytes 55 1D 20) as critical. mbedTLS does not implement Certificate Policies
  // natively and aborts parsing with MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE unless
  // accepted via this extension callback. All other unknown critical extensions
  // remain rejected and full chain/signature/SAN/time verification stays enforced.
  static const unsigned char kOidCertificatePolicies[] = {0x55, 0x1D, 0x20};
  if (critical && oid && oid->len == sizeof(kOidCertificatePolicies) &&
      memcmp(oid->p, kOidCertificatePolicies, sizeof(kOidCertificatePolicies)) == 0) {
    return 0;
  }
  return MBEDTLS_ERR_X509_FEATURE_UNAVAILABLE;
}

int __wrap_mbedtls_x509_crt_parse_der(mbedtls_x509_crt *chain,
                                      const unsigned char *buf,
                                      size_t buflen) {
  return mbedtls_x509_crt_parse_der_with_ext_cb(chain, buf, buflen, 1,
                                                gsmaCertExtCallback, nullptr);
}
}

extern const uint8_t rspBundleStart[] asm("_binary_x509_crt_bundle_start");
extern const uint8_t rspBundleEnd[] asm("_binary_x509_crt_bundle_end");

namespace {

// Official GSMA SGP.22 RSP2 Root CI1 (SKID 81370f5125d0b1d408d4c3b232e6d25e795bebfb,
// valid 2017-02-22 .. 2052-02-21) encoded in ESP-IDF v2 x509_crt_bundle format
// (uint32 LE offset=4, uint16 LE subject_len=70, uint16 LE spki_len=91, Subject DER, SPKI DER).
const uint8_t GSMA_RSP_CA_BUNDLE[] = {
    0x04, 0x00, 0x00, 0x00, 0x46, 0x00, 0x5B, 0x00, 0x30, 0x44, 0x31, 0x18,
    0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x0F, 0x47, 0x53, 0x4D,
    0x20, 0x41, 0x73, 0x73, 0x6F, 0x63, 0x69, 0x61, 0x74, 0x69, 0x6F, 0x6E,
    0x31, 0x28, 0x30, 0x26, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x1F, 0x47,
    0x53, 0x4D, 0x20, 0x41, 0x73, 0x73, 0x6F, 0x63, 0x69, 0x61, 0x74, 0x69,
    0x6F, 0x6E, 0x20, 0x2D, 0x20, 0x52, 0x53, 0x50, 0x32, 0x20, 0x52, 0x6F,
    0x6F, 0x74, 0x20, 0x43, 0x49, 0x31, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
    0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48,
    0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x9D, 0x6A, 0xBA,
    0xD2, 0xF4, 0x1C, 0x23, 0x17, 0xE7, 0x61, 0x89, 0xEB, 0xF8, 0xDE, 0x89,
    0xBB, 0x00, 0xA9, 0x97, 0xD4, 0x2D, 0x68, 0xFF, 0x5F, 0x5D, 0x29, 0xFC,
    0xC8, 0xA7, 0xEA, 0xC7, 0x99, 0x37, 0xE8, 0x5F, 0xE6, 0x59, 0x68, 0xBD,
    0xB0, 0x8D, 0xB8, 0x1D, 0xA7, 0xBA, 0x72, 0xF3, 0xF8, 0xEF, 0x14, 0x0F,
    0x44, 0x94, 0x08, 0x15, 0x15, 0xA3, 0xC7, 0xBA, 0x9F, 0xD5, 0xF5, 0x4E,
    0xE6,
};

constexpr char BPP_TEMP_PATH[] = "/esim_bpp.bin";
constexpr size_t MAX_RESPONSE_BYTES = 64 * 1024;
constexpr size_t MAX_BPP_META_BYTES = 8 * 1024;
constexpr size_t MAX_BPP_RAM_TAIL_BYTES = 24 * 1024;
constexpr size_t MAX_ACTIVATION_LENGTH = 1024;
constexpr size_t MAX_CONFIRMATION_LENGTH = 64;
constexpr unsigned long RESPONSE_DEADLINE_MS = 90000;

enum class Phase {
  Idle,
  OpenCard,
  ReadChallenge,
  InitiateAuthentication,
  AuthenticateServer,
  AuthenticateCard,
  PrepareDownload,
  Download,
  Install,
  Notify,
  Cancel
};

const char *phaseName(Phase phase) {
  switch (phase) {
    case Phase::Idle: return "idle";
    case Phase::OpenCard: return "open_card";
    case Phase::ReadChallenge: return "read_challenge";
    case Phase::InitiateAuthentication: return "initiate_auth";
    case Phase::AuthenticateServer: return "auth_server";
    case Phase::AuthenticateCard: return "auth_card";
    case Phase::PrepareDownload: return "prepare_download";
    case Phase::Download: return "download";
    case Phase::Install: return "install";
    case Phase::Notify: return "notify";
    case Phase::Cancel: return "cancel";
  }
  return "unknown";
}

struct DownloadJob {
  Phase phase = Phase::Idle;
  bool done = false;
  bool installed = false;
  String message;
  String transportError;
  String host;
  String matchingId;
  String confirmation;
  int channel = -1;
  size_t bppFileBytes = 0;
  uint8_t *bppRamTail = nullptr;
  size_t bppRamTailLen = 0;
  euicc_ctx ctx{};
  es10b_load_bound_profile_package_result result{};
};

DownloadJob job;

void cleanupBppStorage() {
  if (job.bppRamTail) {
    free(job.bppRamTail);
    job.bppRamTail = nullptr;
  }
  job.bppRamTailLen = 0;
  job.bppFileBytes = 0;
  if (smsStoreIsReady() && LittleFS.exists(BPP_TEMP_PATH)) {
    LittleFS.remove(BPP_TEMP_PATH);
  }
}

bool letterOrDigit(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

String urlDecode(const String &input) {
  String out;
  out.reserve(input.length());
  for (size_t i = 0; i < input.length(); ++i) {
    const char c = input[i];
    if (c == '%' && i + 2 < input.length()) {
      const int hi = hexVal(input[i + 1]);
      const int lo = hexVal(input[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out += static_cast<char>((hi << 4) | lo);
        i += 2;
        continue;
      }
    } else if (c == '+') {
      out += ' ';
      continue;
    }
    out += c;
  }
  return out;
}

void unwrapProvisioningUrl(String &code) {
  code.trim();
  if (code.startsWith("LPA:1$") || code.startsWith("lpa:1$")) {
    if (code.startsWith("lpa:1$")) {
      code = "LPA:1$" + code.substring(6);
    }
    return;
  }
  // Support Apple Universal Links and similar provisioning URLs:
  // https://esimsetup.apple.com/esim_qrcode_provisioning?carddata=LPA:1$...
  const int queryPos = code.indexOf('?');
  if (queryPos < 0) return;
  const String lower = code;
  int start = queryPos + 1;
  while (start < static_cast<int>(code.length())) {
    int amp = code.indexOf('&', start);
    if (amp < 0) amp = code.indexOf('#', start);
    if (amp < 0) amp = code.length();
    const int eq = code.indexOf('=', start);
    if (eq > start && eq < amp) {
      String key = code.substring(start, eq);
      key.toLowerCase();
      if (key == "carddata" || key == "lpa") {
        String val = urlDecode(code.substring(eq + 1, amp));
        val.trim();
        if (val.startsWith("lpa:1$")) val = "LPA:1$" + val.substring(6);
        code = val;
        return;
      }
    }
    if (amp >= static_cast<int>(code.length()) || code[amp] == '#') break;
    start = amp + 1;
  }
}

bool validHost(const String &value) {
  if (value.length() > 253 || value.indexOf('.') < 1) return false;
  size_t labelLength = 0;
  bool hasLetter = false;
  for (size_t i = 0; i < value.length(); ++i) {
    const char c = value[i];
    if (c == '.') {
      if (!labelLength || value[i - 1] == '-') return false;
      labelLength = 0;
      continue;
    }
    if (!letterOrDigit(c) && !(c == '-' && labelLength)) return false;
    if (c != '-' && (c < '0' || c > '9')) hasLetter = true;
    if (++labelLength > 63) return false;
  }
  return labelLength && !value.endsWith("-") && hasLetter;
}

void clearSecret(String &value) {
  if (value.length()) mbedtls_platform_zeroize(value.begin(), value.length());
  value = String();
}

bool parseActivation(String &code, const String &confirmation, String &host,
                     String &matchingId, String &error) {
  code.trim();
  if (code.length() > MAX_ACTIVATION_LENGTH) {
    error = "激活码过长";
    return false;
  }
  unwrapProvisioningUrl(code);
  if (!code.startsWith("LPA:1$")) {
    error = "请输入 LPA:1$ 激活字符串或 esimsetup.apple.com 链接";
    return false;
  }

  const int addressEnd = code.indexOf('$', 6);
  if (addressEnd < 0) {
    error = "激活码缺少 SM-DP+ 地址或 Matching ID";
    return false;
  }
  host = code.substring(6, addressEnd);
  const int tokenEnd = code.indexOf('$', addressEnd + 1);
  matchingId = tokenEnd < 0 ? code.substring(addressEnd + 1) : code.substring(addressEnd + 1, tokenEnd);
  if (!validHost(host)) {
    error = "SM-DP+ 地址必须是域名";
    return false;
  }
  for (size_t i = 0; i < matchingId.length(); ++i) {
    const char c = matchingId[i];
    if (!letterOrDigit(c) && c != '-' && c != '_' && c != '.') {
      error = "激活码中的 Matching ID 格式无效";
      return false;
    }
  }

  if (tokenEnd >= 0) {
    const int oidEnd = code.indexOf('$', tokenEnd + 1);
    if (oidEnd != tokenEnd + 1 && tokenEnd + 1 != code.length()) {
      error = "暂不支持包含 SM-DP+ OID 的激活码";
      return false;
    }
    if (oidEnd >= 0 && code.substring(oidEnd + 1) != "1") {
      error = "激活码中的确认码标记无效";
      return false;
    }
    if (oidEnd >= 0 && !confirmation.length()) {
      error = "运营商要求提供确认码";
      return false;
    }
  }

  if (confirmation.length() > MAX_CONFIRMATION_LENGTH) {
    error = "确认码过长";
    return false;
  }
  for (size_t i = 0; i < confirmation.length(); ++i) {
    if (!letterOrDigit(confirmation[i])) {
      error = "确认码只支持字母和数字";
      return false;
    }
  }
  return true;
}

// Standard small JSON response collector (initiateAuthentication, authenticateClient, etc.)
class RspResponse : public Stream {
public:
  ~RspResponse() override { free(buffer); }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() override {}
  size_t write(uint8_t byte) override { return write(&byte, 1); }

  size_t write(const uint8_t *data, size_t length) override {
    if (job.transportError.length()) return 0;
    if (millis() - startedAt >= RESPONSE_DEADLINE_MS) {
      job.transportError = "SM-DP+ 响应超时";
      return 0;
    }
    if (length > MAX_RESPONSE_BYTES - used || !reserve(used + length + 1)) {
      if (!job.transportError.length()) job.transportError = "SM-DP+ 响应超过 64 KiB";
      return 0;
    }
    for (size_t i = 0; i < length; ++i) {
      if (!acceptJsonByte(data[i])) {
        job.transportError = "SM-DP+ 响应格式无效";
        return 0;
      }
    }
    memcpy(buffer + used, data, length);
    used += length;
    server.handleClient();
    return length;
  }

  bool reserve(size_t required) {
    if (required <= capacity) return true;
    if (required > MAX_RESPONSE_BYTES + 1) {
      job.transportError = "SM-DP+ 响应超过 64 KiB";
      return false;
    }
    const size_t next = capacity ? min(MAX_RESPONSE_BYTES + 1, max(required, capacity * 2)) : required;
    uint8_t *memory = static_cast<uint8_t *>(realloc(buffer, next));
    if (!memory) {
      job.transportError = "设备内存不足，无法读取此 Profile";
      return false;
    }
    buffer = memory;
    capacity = next;
    return true;
  }

  size_t size() const { return used; }

  uint8_t *release() {
    if (!reserve(used + 1)) return nullptr;
    buffer[used] = 0;
    uint8_t *result = buffer;
    buffer = nullptr;
    return result;
  }

private:
  bool acceptJsonByte(uint8_t c) {
    if (escaped) {
      escaped = false;
    } else if (quoted) {
      escaped = c == '\\';
      if (c == '"') quoted = false;
    } else if (c == '"') {
      quoted = true;
    } else if (c == '{' || c == '[') {
      if (++depth > 24) return false;
    } else if (c == '}' || c == ']') {
      if (!depth) return false;
      --depth;
    }
    return c != 0;
  }

  uint8_t *buffer = nullptr;
  size_t capacity = 0;
  size_t used = 0;
  uint8_t depth = 0;
  bool quoted = false;
  bool escaped = false;
  const unsigned long startedAt = millis();
};

// Streaming getBoundProfilePackage collector: decodes the Base64
// "boundProfilePackage" value on the fly into LittleFS (+ optional RAM tail)
// while preserving the small JSON envelope (header/status/transactionId).
class BppStreamResponse : public Stream {
public:
  BppStreamResponse() {
    meta.reserve(512);
    cleanupBppStorage();
    if (smsStoreIsReady()) {
      bppFile = LittleFS.open(BPP_TEMP_PATH, "w");
    }
  }

  ~BppStreamResponse() override {
    if (bppFile) bppFile.close();
  }

  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  void flush() override {}
  size_t write(uint8_t byte) override { return write(&byte, 1); }

  size_t write(const uint8_t *data, size_t length) override {
    if (job.transportError.length()) return 0;
    if (millis() - startedAt >= RESPONSE_DEADLINE_MS) {
      job.transportError = "SM-DP+ 下载超时";
      return 0;
    }
    for (size_t i = 0; i < length; ++i) {
      if (!processByte(data[i])) return 0;
    }
    bytesSeen += length;
    server.handleClient();
    return length;
  }

  bool finalize() {
    if (capturingBpp) {
      job.transportError = "Profile 数据流未完整结束";
      return false;
    }
    if (!flushBppChunk()) return false;
    if (bppFile) {
      bppFile.close();
    }
    job.bppFileBytes = fileWritten;
    job.bppRamTail = ramTail;
    job.bppRamTailLen = ramTailLen;
    ramTail = nullptr;
    ramTailLen = 0;
    ramTailCap = 0;
    return true;
  }

  size_t seen() const { return bytesSeen; }

  uint8_t *releaseMeta(uint32_t &outLen) {
    outLen = meta.length();
    uint8_t *copy = static_cast<uint8_t *>(malloc(outLen + 1));
    if (!copy) {
      job.transportError = "设备内存不足";
      return nullptr;
    }
    memcpy(copy, meta.c_str(), outLen);
    copy[outLen] = 0;
    return copy;
  }

  void abortCleanup() {
    if (bppFile) bppFile.close();
    if (ramTail) {
      free(ramTail);
      ramTail = nullptr;
    }
    ramTailLen = 0;
    ramTailCap = 0;
    cleanupBppStorage();
  }

private:
  static int b64Value(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  }

  bool appendMeta(uint8_t c) {
    if (meta.length() >= MAX_BPP_META_BYTES) {
      job.transportError = "SM-DP+ 响应头部过长";
      return false;
    }
    meta += static_cast<char>(c);
    return true;
  }

  bool writeDecodedBytes(const uint8_t *bytes, size_t count) {
    for (size_t i = 0; i < count; ++i) {
      chunk[chunkLen++] = bytes[i];
      if (chunkLen == sizeof(chunk)) {
        if (!flushBppChunk()) return false;
      }
    }
    return true;
  }

  bool flushBppChunk() {
    if (!chunkLen) return true;
    size_t offset = 0;
    if (bppFile && !fileFull) {
      const size_t wrote = bppFile.write(chunk, chunkLen);
      fileWritten += wrote;
      offset = wrote;
      if (wrote < chunkLen) {
        fileFull = true;
      }
    }
    if (offset < chunkLen) {
      const size_t rem = chunkLen - offset;
      if (ramTailLen + rem > MAX_BPP_RAM_TAIL_BYTES) {
        job.transportError = "Profile 超过设备存储上限";
        return false;
      }
      if (ramTailLen + rem > ramTailCap) {
        const size_t nextCap = min(MAX_BPP_RAM_TAIL_BYTES,
                                   max(ramTailLen + rem, ramTailCap ? ramTailCap * 2 : static_cast<size_t>(4096)));
        uint8_t *mem = static_cast<uint8_t *>(realloc(ramTail, nextCap));
        if (!mem) {
          job.transportError = "设备内存不足，无法缓存此 Profile";
          return false;
        }
        ramTail = mem;
        ramTailCap = nextCap;
      }
      memcpy(ramTail + ramTailLen, chunk + offset, rem);
      ramTailLen += rem;
    }
    chunkLen = 0;
    return true;
  }

  bool feedBase64Char(uint8_t c) {
    if (c == '\r' || c == '\n' || c == ' ' || c == '\t') return true;
    if (c != '=' && b64Value(c) < 0) {
      job.transportError = "Profile Base64 数据无效";
      return false;
    }
    b64Quad[b64Count++] = c;
    if (b64Count < 4) return true;
    b64Count = 0;
    const int v0 = b64Value(b64Quad[0]);
    const int v1 = b64Value(b64Quad[1]);
    if (v0 < 0 || v1 < 0) {
      job.transportError = "Profile Base64 数据无效";
      return false;
    }
    uint8_t out[3];
    size_t outLen = 1;
    out[0] = static_cast<uint8_t>((v0 << 2) | (v1 >> 4));
    if (b64Quad[2] != '=') {
      const int v2 = b64Value(b64Quad[2]);
      if (v2 < 0) {
        job.transportError = "Profile Base64 数据无效";
        return false;
      }
      out[1] = static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2));
      outLen = 2;
      if (b64Quad[3] != '=') {
        const int v3 = b64Value(b64Quad[3]);
        if (v3 < 0) {
          job.transportError = "Profile Base64 数据无效";
          return false;
        }
        out[2] = static_cast<uint8_t>(((v2 & 0x03) << 6) | v3);
        outLen = 3;
      }
    }
    return writeDecodedBytes(out, outLen);
  }

  bool processByte(uint8_t c) {
    if (c == 0) {
      job.transportError = "SM-DP+ 响应包含无效字节";
      return false;
    }
    if (capturingBpp) {
      if (bppEscaped) {
        bppEscaped = false;
        if (c == '/') return feedBase64Char('/');
        if (c == 'r' || c == 'n' || c == 't') return true;
        job.transportError = "Profile 字符串包含不支持的转义";
        return false;
      }
      if (c == '\\') {
        bppEscaped = true;
        return true;
      }
      if (c == '"') {
        if (b64Count != 0) {
          job.transportError = "Profile Base64 长度不完整";
          return false;
        }
        capturingBpp = false;
        expectValue = false;
        lastKeyIsBpp = false;
        return appendMeta('"');
      }
      return feedBase64Char(c);
    }

    if (!appendMeta(c)) return false;

    if (escaped) {
      escaped = false;
      return true;
    }
    if (inString) {
      if (c == '\\') {
        escaped = true;
      } else if (c == '"') {
        inString = false;
        if (capturingKey) {
          capturingKey = false;
          lastKeyIsBpp = (currentKey == "boundProfilePackage");
          currentKey = "";
        }
      } else if (capturingKey && currentKey.length() < 32) {
        currentKey += static_cast<char>(c);
      }
      return true;
    }

    if (c == '"') {
      if (depth == 1 && expectValue && lastKeyIsBpp) {
        capturingBpp = true;
        bppEscaped = false;
        b64Count = 0;
        return true;
      }
      inString = true;
      if (depth == 1 && nextStringIsKey) {
        capturingKey = true;
        currentKey = "";
        nextStringIsKey = false;
      }
    } else if (c == '{') {
      if (++depth > 24) {
        job.transportError = "SM-DP+ 响应格式无效";
        return false;
      }
      if (depth == 1) {
        nextStringIsKey = true;
        expectValue = false;
        lastKeyIsBpp = false;
      } else {
        expectValue = false;
        lastKeyIsBpp = false;
      }
    } else if (c == '[') {
      if (++depth > 24) {
        job.transportError = "SM-DP+ 响应格式无效";
        return false;
      }
      expectValue = false;
      lastKeyIsBpp = false;
    } else if (c == '}' || c == ']') {
      if (!depth) {
        job.transportError = "SM-DP+ 响应格式无效";
        return false;
      }
      --depth;
      if (depth == 1) {
        expectValue = false;
        lastKeyIsBpp = false;
      }
    } else if (depth == 1 && c == ':') {
      expectValue = true;
    } else if (depth == 1 && c == ',') {
      expectValue = false;
      lastKeyIsBpp = false;
      nextStringIsKey = true;
    }
    return true;
  }

  String meta;
  File bppFile;
  bool fileFull = false;
  size_t fileWritten = 0;
  uint8_t *ramTail = nullptr;
  size_t ramTailLen = 0;
  size_t ramTailCap = 0;
  uint8_t chunk[512];
  size_t chunkLen = 0;
  uint8_t b64Quad[4];
  uint8_t b64Count = 0;
  size_t bytesSeen = 0;

  uint8_t depth = 0;
  bool inString = false;
  bool escaped = false;
  bool nextStringIsKey = false;
  bool capturingKey = false;
  bool expectValue = false;
  bool lastKeyIsBpp = false;
  bool capturingBpp = false;
  bool bppEscaped = false;
  String currentKey;
  const unsigned long startedAt = millis();
};

int rspRequestWithCa(const char *url, uint32_t *status, uint8_t **rx, uint32_t *rxLength,
                     const uint8_t *tx, uint32_t txLength, const char **headers,
                     bool useGsmaCa, int &outHttpStatus) {
  job.transportError = "";
  outHttpStatus = 0;
  const bool streamBpp = strstr(url, "/getBoundProfilePackage") != nullptr;

  NetworkClientSecure client;
  if (useGsmaCa) {
    client.setCACertBundle(GSMA_RSP_CA_BUNDLE, sizeof(GSMA_RSP_CA_BUNDLE));
  } else {
    client.setCACertBundle(rspBundleStart, rspBundleEnd - rspBundleStart);
  }
  client.setHandshakeTimeout(15);

  HTTPClient http;
  if (!http.begin(client, url)) {
    job.transportError = "无法建立 SM-DP+ HTTPS 请求";
    return -1;
  }

  http.setReuse(false);
  http.setConnectTimeout(15000);
  http.setTimeout(30000);
  http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  for (const char **header = headers; header && *header; ++header) {
    String line(*header);
    const int split = line.indexOf(": ");
    if (split > 0) {
      const String name = line.substring(0, split);
      const String value = line.substring(split + 2);
      if (name.equalsIgnoreCase("User-Agent")) http.setUserAgent(value);
      else http.addHeader(name, value);
    }
  }

  const int httpStatus = http.POST(const_cast<uint8_t *>(tx), txLength);
  outHttpStatus = httpStatus;
  if (httpStatus <= 0) {
    char tlsErr[128] = {};
    const int errCode = client.lastError(tlsErr, sizeof(tlsErr));
    logCaptureLn(String("SM-DP+ HTTP/TLS 失败 (ca=") + (useGsmaCa ? "gsma" : "mozilla") +
                 ", http=" + String(httpStatus) + ", tls=" + String(errCode) +
                 ", msg=" + tlsErr + ")");
  }
  const int contentLength = http.getSize();
  bool complete = httpStatus > 0;

  if (streamBpp) {
    BppStreamResponse response;
    if (httpStatus >= 200 && httpStatus < 300 && httpStatus != HTTP_CODE_NO_CONTENT) {
      const int bytes = http.writeToStream(&response);
      complete = bytes >= 0 && size_t(bytes) == response.seen() &&
                 (contentLength < 0 || bytes == contentLength);
      if (complete) complete = response.finalize();
    }
    http.end();
    if (!complete) {
      response.abortCleanup();
      if (!job.transportError.length()) {
        job.transportError = "SM-DP+ HTTPS 请求失败 (" + String(httpStatus) + ")，请检查网络、时间和证书";
      }
      return -1;
    }
    *status = static_cast<uint32_t>(httpStatus);
    *rx = response.releaseMeta(*rxLength);
    return *rx ? 0 : -1;
  }

  RspResponse response;
  if (httpStatus >= 200 && httpStatus < 300 && httpStatus != HTTP_CODE_NO_CONTENT) {
    complete = contentLength <= static_cast<int>(MAX_RESPONSE_BYTES);
    if (!complete) job.transportError = "SM-DP+ 响应超过 64 KiB";
    if (complete && contentLength > 0) complete = response.reserve(contentLength + 1);
    if (complete) {
      const int bytes = http.writeToStream(&response);
      complete = bytes >= 0 && size_t(bytes) == response.size() &&
                 (contentLength < 0 || bytes == contentLength);
    }
  }
  http.end();
  if (!complete) {
    if (!job.transportError.length()) {
      job.transportError = "SM-DP+ HTTPS 请求失败 (" + String(httpStatus) + ")，请检查网络、时间和证书";
    }
    return -1;
  }

  *status = static_cast<uint32_t>(httpStatus);
  *rxLength = response.size();
  *rx = response.release();
  return *rx ? 0 : -1;
}

int rspRequest(euicc_ctx *, const char *url, uint32_t *status, uint8_t **rx,
               uint32_t *rxLength, const uint8_t *tx, uint32_t txLength, const char **headers) {
  int httpStatus = 0;
  // First verify against GSMA SGP.22 RSP2 Root CI1 (used by production SM-DP+ servers).
  if (rspRequestWithCa(url, status, rx, rxLength, tx, txLength, headers, true, httpStatus) == 0) {
    return 0;
  }
  // If TLS/connect failed before receiving an HTTP response, fall back to the
  // standard WebPKI CA bundle for SM-DP+ hosts using WebPKI certificates.
  if (httpStatus <= 0) {
    return rspRequestWithCa(url, status, rx, rxLength, tx, txLength, headers, false, httpStatus);
  }
  return -1;
}

int connectCard(euicc_ctx *) {
  return 0;  // The job already holds the modem's exclusive lock.
}

void disconnectCard(euicc_ctx *) {}

int openChannel(euicc_ctx *, const uint8_t *, uint8_t) {
  job.channel = esimOpenProvisioningChannel(job.transportError);
  return job.channel;
}

void closeChannel(euicc_ctx *, uint8_t channel) {
  esimCloseProvisioningChannel(channel);
  job.channel = -1;
}

int exchangeApdu(euicc_ctx *, uint8_t **rx, uint32_t *rxLength, const uint8_t *tx, uint32_t txLength) {
  char command[521];
  if (txLength < 4 || txLength > 260 ||
      euicc_hexutil_bin2hex(command, sizeof(command), tx, txLength) < 0) return -1;
  String data;
  uint16_t status = 0;
  if (!esimProvisioningApdu(job.channel, command, data, status, job.transportError)) return -1;
  const size_t bytes = data.length() / 2;
  uint8_t *result = static_cast<uint8_t *>(malloc(bytes + 2));
  if (!result) {
    job.transportError = "设备内存不足，无法读取卡片响应";
    return -1;
  }
  if (bytes && euicc_hexutil_hex2bin_r(result, bytes, data.c_str(), data.length()) != int(bytes)) {
    free(result);
    job.transportError = "卡片返回了无效响应";
    return -1;
  }
  result[bytes] = status >> 8;
  result[bytes + 1] = status & 0xff;
  *rx = result;
  *rxLength = bytes + 2;
  return 0;
}

const euicc_apdu_interface CARD_INTERFACE = {connectCard, disconnectCard, openChannel,
                                              closeChannel, exchangeApdu, nullptr};
const euicc_http_interface HTTP_INTERFACE = {rspRequest, nullptr};

struct BppStreamReader {
  File file;
  size_t fileBytes = 0;
  size_t filePos = 0;
  const uint8_t *ramTail = nullptr;
  size_t ramTailLen = 0;
  size_t ramPos = 0;
  size_t totalBytes = 0;
  int lastPct = -1;
};

int readBppStream(void *userdata, uint8_t *buf, size_t len) {
  BppStreamReader *reader = static_cast<BppStreamReader *>(userdata);
  size_t copied = 0;
  if (reader->filePos < reader->fileBytes && reader->file) {
    const size_t avail = reader->fileBytes - reader->filePos;
    const size_t want = min(len, avail);
    const int n = reader->file.read(buf, want);
    if (n <= 0) return -1;
    reader->filePos += static_cast<size_t>(n);
    copied += static_cast<size_t>(n);
  }
  if (copied < len && reader->ramPos < reader->ramTailLen && reader->ramTail) {
    const size_t avail = reader->ramTailLen - reader->ramPos;
    const size_t want = min(len - copied, avail);
    memcpy(buf + copied, reader->ramTail + reader->ramPos, want);
    reader->ramPos += want;
    copied += want;
  }
  return copied > 0 ? static_cast<int>(copied) : 0;
}

void onBppProgress(void *userdata, size_t processed) {
  BppStreamReader *reader = static_cast<BppStreamReader *>(userdata);
  if (reader->totalBytes > 0) {
    const int pct = static_cast<int>(min<size_t>(99, (processed * 100) / reader->totalBytes));
    if (pct != reader->lastPct) {
      reader->lastPct = pct;
      job.message = "正在安装 Profile (" + String(pct) + "%)，请保持设备供电";
    }
  }
  server.handleClient();
}

void finish(bool installed) {
  if (job.channel >= 0) euicc_fini(&job.ctx);
  euicc_http_cleanup(&job.ctx);
  cleanupBppStorage();
  job.ctx = {};
  clearSecret(job.matchingId);
  clearSecret(job.confirmation);
  job.host = "";
  job.transportError = "";
  esimManagerInvalidateProfiles();
  modemReleaseExclusive();
  job.installed = installed;
  job.done = true;
  job.phase = Phase::Idle;
  logCaptureLn(String("eSIM 写入结束: ") + (installed ? "成功 - " : "失败 - ") + job.message);
}

void next(Phase phase, const char *message) {
  job.transportError = "";
  job.phase = phase;
  job.message = message;
  logCaptureLn(String("eSIM 写入阶段 [") + phaseName(phase) + "]: " + message);
}

bool rspStatusCode(const char *text) {
  if (!text[0]) return false;
  for (const char *c = text; *c; ++c) {
    if (*c != '.' && (*c < '0' || *c > '9')) return false;
  }
  return strcmp(text, "0.0.0") != 0;
}

void fail(const char *message) {
  job.message = message;
  if (job.transportError.length()) {
    job.message += "：" + job.transportError;
  } else if (rspStatusCode(job.ctx.http.status.subjectCode) && rspStatusCode(job.ctx.http.status.reasonCode)) {
    job.message += "（SM-DP+ ";
    job.message += job.ctx.http.status.subjectCode;
    job.message += " / ";
    job.message += job.ctx.http.status.reasonCode;
    if (job.ctx.http.status.message[0] && strcmp(job.ctx.http.status.message, "unknown") != 0) {
      job.message += ": ";
      job.message += job.ctx.http.status.message;
    }
    job.message += "）";
  } else if (job.ctx.http.status.message[0] && strcmp(job.ctx.http.status.message, "unknown") != 0) {
    job.message += "（";
    job.message += job.ctx.http.status.message;
    job.message += "）";
  }
  if (job.phase == Phase::Install) {
    job.message += "。请先重新读取 Profile 列表，再决定是否重试";
    finish(false);
  } else if (job.channel >= 0 && job.ctx.http._internal.transaction_id_bin) {
    job.phase = Phase::Cancel;
  } else {
    finish(false);
  }
}

void sendInstallNotification() {
  es10b_pending_notification notification{};
  bool sent = job.result.notificationSequencePresent &&
      es10b_retrieve_notifications_list(&job.ctx, &notification, job.result.seqNumber) == 0 &&
      notification.notificationAddress && validHost(notification.notificationAddress);
  if (sent) {
    job.ctx.http.server_address = notification.notificationAddress;
    sent = es9p_handle_notification(&job.ctx, notification.b64_PendingNotification) == 0;
    job.ctx.http.server_address = job.host.c_str();
    if (sent) es10b_remove_notification_from_list(&job.ctx, job.result.seqNumber);
  }
  es10b_pending_notification_free(&notification);
  if (job.installed) {
    job.message = sent ? "Profile 已安装，可在列表中启用"
                       : "Profile 已安装，运营商回执尚未送达";
  } else {
    job.message = "卡片拒绝安装 Profile（eUICC 错误 " + String(job.result.errorReason) +
                  "，命令 " + String(job.result.bppCommandId) + "）";
  }
  finish(job.installed);
}

}  // namespace

bool esimDownloadActive() {
  return job.phase != Phase::Idle;
}

bool esimStartDownload(String activationCode, String confirmationCode, String &error) {
  if (esimIsBusy() || operatorManagerIsBusy() || simManagerIsBusy() ||
      smsStoredMessageIsBusy() || otaManagerBusy() || modemIsBusy()) {
    error = "设备正在处理其他任务，请稍后重试";
    return false;
  }
  if (!WiFi.isConnected() || time(nullptr) < 1704067200) {
    error = "请先让设备连接可上网的 Wi-Fi，并等待时间同步";
    return false;
  }
  String host, matchingId;
  confirmationCode.trim();
  const bool valid = parseActivation(activationCode, confirmationCode, host, matchingId, error);
  clearSecret(activationCode);
  if (!valid || !modemAcquireExclusive()) {
    clearSecret(confirmationCode);
    clearSecret(matchingId);
    if (valid) error = "模组忙，请稍后重试";
    return false;
  }

  cleanupBppStorage();
  job = DownloadJob{};
  job.host = std::move(host);
  job.matchingId = std::move(matchingId);
  job.confirmation = std::move(confirmationCode);
  job.ctx.http.server_address = job.host.c_str();
  job.ctx.http.interface = &HTTP_INTERFACE;
  job.ctx.apdu.interface = &CARD_INTERFACE;
  next(Phase::OpenCard, "正在连接 eUICC");
  return true;
}

String esimDownloadJson() {
  return String("{\"ok\":true,\"active\":") + (esimDownloadActive() ? "true" : "false") +
         ",\"done\":" + (job.done ? "true" : "false") + ",\"installed\":" +
         (job.installed ? "true" : "false") + ",\"phase\":\"" + phaseName(job.phase) +
         "\",\"bppBytes\":" + String(job.bppFileBytes + job.bppRamTailLen) +
         ",\"message\":\"" + jsonEscape(job.message) + "\"}";
}

void esimDownloadLoop() {
  switch (job.phase) {
    case Phase::Idle:
      break;
    case Phase::OpenCard:
      if (euicc_init(&job.ctx) != 0) fail("无法打开 eUICC 管理通道");
      else next(Phase::ReadChallenge, "正在读取卡片认证数据");
      break;
    case Phase::ReadChallenge:
      if (es10b_get_euicc_challenge_and_info(&job.ctx) != 0) fail("无法读取卡片认证数据");
      else next(Phase::InitiateAuthentication, "正在连接运营商");
      break;
    case Phase::InitiateAuthentication:
      if (es9p_initiate_authentication(&job.ctx) != 0) fail("运营商认证启动失败");
      else next(Phase::AuthenticateServer, "正在验证运营商身份");
      break;
    case Phase::AuthenticateServer: {
      const char *matchingId = job.matchingId.length() ? job.matchingId.c_str() : nullptr;
      const int result = es10b_authenticate_server(&job.ctx, matchingId, nullptr);
      clearSecret(job.matchingId);
      if (result != 0) fail("卡片未能验证运营商身份");
      else next(Phase::AuthenticateCard, "正在向运营商验证卡片");
      break;
    }
    case Phase::AuthenticateCard:
      if (es9p_authenticate_client(&job.ctx) != 0) fail("运营商未接受卡片或激活码");
      else next(Phase::PrepareDownload, "正在准备下载");
      break;
    case Phase::PrepareDownload: {
      const char *confirmation = job.confirmation.length() ? job.confirmation.c_str() : nullptr;
      const int result = es10b_prepare_download(&job.ctx, confirmation);
      clearSecret(job.confirmation);
      if (result != 0) fail("卡片未能准备下载");
      else next(Phase::Download, "正在下载 Profile");
      break;
    }
    case Phase::Download:
      if (es9p_get_bound_profile_package(&job.ctx) != 0) {
        fail("Profile 下载失败");
      } else {
        const size_t total = job.bppFileBytes + job.bppRamTailLen;
        logCaptureLn("Profile 下载完成，二进制大小: " + String(total) + " 字节");
        next(Phase::Install, "正在安装 Profile，请保持设备供电");
      }
      break;
    case Phase::Install: {
      const size_t total = job.bppFileBytes + job.bppRamTailLen;
      if (total > 0) {
        BppStreamReader reader{};
        reader.fileBytes = job.bppFileBytes;
        reader.ramTail = job.bppRamTail;
        reader.ramTailLen = job.bppRamTailLen;
        reader.totalBytes = total;
        bool openOk = true;
        if (reader.fileBytes > 0) {
          reader.file = LittleFS.open(BPP_TEMP_PATH, "r");
          openOk = static_cast<bool>(reader.file);
        }
        job.installed = openOk &&
            es10b_load_bound_profile_package_stream(&job.ctx, &job.result, readBppStream,
                                                    onBppProgress, &reader) == 0;
        if (reader.file) reader.file.close();
        cleanupBppStorage();
      } else {
        job.installed = es10b_load_bound_profile_package(&job.ctx, &job.result) == 0;
      }
      if (job.installed || job.result.notificationSequencePresent) {
        next(Phase::Notify, "正在向运营商发送安装回执");
      } else {
        fail("未能确认 Profile 已安装");
      }
      break;
    }
    case Phase::Notify:
      sendInstallNotification();
      break;
    case Phase::Cancel:
      if (es10b_cancel_session(&job.ctx, ES10B_CANCEL_SESSION_REASON_POSTPONED) == 0) {
        es9p_cancel_session(&job.ctx);
      }
      finish(false);
      break;
  }
}
