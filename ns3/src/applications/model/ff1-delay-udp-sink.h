#ifndef FF1_DELAY_UDP_SINK_H
#define FF1_DELAY_UDP_SINK_H

#include "ns3/application.h"
#include "ns3/socket.h"
#include "ns3/address.h"
#include "ns3/ptr.h"

#include <map>
#include <string>
#include <memory>
#include "ff1-engine-aesgcm.h"

// 수신측 FF1 복호화(전체 구간 오버헤드 측정)용 전방 선언.
// 완전한 정의는 .cc 에서만 포함 (헤더 의존성 최소화).
namespace ff1proposed { struct FF1Proposed; }
namespace ns3 { namespace ff1yang { struct Ff1Yang2024; } }

namespace ns3 {

class Ff1DelayUdpSink : public Application
{
public:
  static TypeId GetTypeId(void);
  Ff1DelayUdpSink();
  virtual ~Ff1DelayUdpSink();

  void Setup(uint16_t port);

protected:
  virtual void DoDispose(void);

private:
  virtual void StartApplication(void);
  virtual void StopApplication(void);

  void HandleRead(Ptr<Socket> socket);

  uint16_t m_port;
  Ptr<Socket> m_socket;
  uint32_t m_totalRx;
  double m_totalNetworkDelay;
  double m_totalE2EDelay;
  double m_totalCryptoTime;
  uint32_t m_packetsWithCrypto;
  uint64_t m_totalBytesRx;     // total payload bytes received (excl. NS-3 headers)
  uint32_t m_origPayloadSize;  // original payload size before encryption (set via attribute)

  // ── Metadata exposure tracking ───────────────────────────────────────────
  bool     m_reportExposure;   // if true, report metadata exposure metrics at stop
  uint32_t m_identLen;         // number of leading bytes treated as identifier block
  std::map<std::string, uint32_t> m_observedIds;  // observed identifier value → frequency

  // ── AES-CTR Header mode ───────────────────────────────────────────────────
  bool        m_useAesCtrHdr;  // if true, decrypt SPP Primary Header before parsing
  std::string m_keyHex;        // AES-128 key (must match client key)

  // ── 수신측 FF1 복호화 (전체 구간/왕복 오버헤드 측정) ──────────────────────
  // 송신측은 27비트 식별자(APID|ST|SST)를 FF1 암호화해 헤더에 배치한다.
  // GS는 라우팅 전에 이를 FF1 복호화해 실제 값을 복원해야 한다(decrypt-then-route).
  // m_decryptFf1=true 면 HandleRead에서 복호화 시간을 실측해 왕복 오버헤드를 보고.
  bool        m_decryptFf1;      // if true, FF1-decrypt the 27-bit identifier at sink
  bool        m_useProposedFf1;  // proposed (session) vs NIST FF1 engine
  bool        m_useYang2024;     // Yang2024 구조최적화 FF1 (비교군)
  uint32_t    m_radix;           // FF1 radix (2 for structured CCSDS)
  std::string m_tweakUtf8;       // FF1 tweak (must match client)
  bool        m_useStructured;   // structured CCSDS payload (identifier in headers)
  std::unique_ptr<ff1proposed::FF1Proposed> m_proposedSession;  // precomputed session
  std::unique_ptr<ff1yang::Ff1Yang2024>     m_yangSession;      // Yang2024 session
  double      m_totalDecryptTime;   // sum of receiver FF1 decrypt CPU time (s)
  uint32_t    m_packetsDecrypted;   // packets FF1-decrypted at sink
  std::map<uint32_t,uint32_t> m_decryptedApids;  // recovered real APID → count (sanity)

  // ── SPP Primary Header tracking ──────────────────────────────────────────
  std::map<uint32_t, uint32_t> m_observedPrimaryApids;  // Primary Header APID → packet count

  // ── PUS Secondary Header tracking ────────────────────────────────────────
  // Parsed from the PUS Secondary Header when SPP SecHdrFlag=1.
  // Per ECSS-E-ST-70-41C §7.4.3.1: byte[1]=ServiceTypeID, byte[2]=MessageSubtypeID.
  // 길이는 속성 PusSecHdrLen (4 = 기존 단순화, 기본값 / 13 = ECSS 표준 TM 헤더). 클라이언트와 같아야 함.
  uint32_t m_pusSecHdrLen;
  bool     m_cycleWalkApid;   // 2026-09-28: 복호 APID ∈ {0,2047} 이면 재복호 (클라이언트와 같아야 함)
  uint64_t m_cwCallsTotal;    // 복호 호출 총수 (재복호 포함)
  uint32_t m_cwMaxCalls;      // 패킷당 최대 복호 호출 수
  std::map<uint8_t, uint32_t>  m_observedSTs;    // Service Type ID → packet count
  std::map<uint8_t, uint32_t>  m_observedSSTs;   // Message Subtype ID → packet count
};

} // namespace ns3

#endif // FF1_DELAY_UDP_SINK_H
