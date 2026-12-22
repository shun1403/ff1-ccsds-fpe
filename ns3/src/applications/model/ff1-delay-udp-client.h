// src/applications/model/ff1-delay-udp-client.h

#ifndef FF1_DELAY_UDP_CLIENT_H
#define FF1_DELAY_UDP_CLIENT_H

#include "ns3/application.h"
#include "ns3/address.h"
#include "ns3/ptr.h"
#include "ns3/socket.h"
#include "ns3/event-id.h"
#include "ns3/nstime.h"

#include <string>
#include <vector>
#include <memory>
#include <map>

// forward-declare FF1Proposed to avoid pulling the heavy header into every TU
namespace ff1proposed { struct FF1Proposed; }
namespace ns3 { namespace ff1yang { struct Ff1Yang2024; } }

namespace ns3 {

class Ff1DelayUdpClient : public Application
{
public:
  static TypeId GetTypeId (void);
  Ff1DelayUdpClient ();
  ~Ff1DelayUdpClient () override;

  void SetRemote (Address ip, uint16_t port);

  // ── CCSDS 133.0-B-2 compliance constants ────────────────────────────────
  // APID is an 11-bit field in the SPP Primary Header (§4.1.3.3.4), valid range 0–2046.
  // Value 2047 (all-ones) is reserved for Idle Packets (§4.1.3.3.4.4).
  static constexpr uint32_t CCSDS_APID_MAX    = 2046;

  // Service Type Identifier and Message Subtype Identifier are standardized fields defined
  // in the PUS Secondary Header (ECSS-E-ST-70-41C §5.4.4, Packet Utilisation Standard).
  // PUS is an application-layer standard built on top of CCSDS 133.0-B-2.
  // The CCSDS Secondary Header Flag (SHF=1) indicates the PUS Secondary Header is present.
  //
  // Service Type Identifier  (8-bit, 0–255): identifies the PUS service (e.g., 3=Housekeeping,
  //                               5=Event Reporting, 11=TC Scheduling)
  // Message Subtype Identifier (8-bit, 0–255): identifies the sub-operation within the service
  //                               (e.g., ST=5, SST=4 → High Severity Event)
  //
  // For FF1 (radix=2), all fields are encoded as binary digit strings (ASCII '0'/'1').
  // APID (binary 11-bit, 0–2046) encoded as 11 binary digits per CCSDS 133.0-B-2 §4.1.3.3.4.
  // Service Type Identifier and Message Subtype Identifier (8-bit, 0–255) each encoded as 8 binary digits
  // per ECSS-E-ST-70-41C §7.4.3.1 (enumerated, 8 bits).
  //
  // Identifier block: APID(11b)+Service Type Identifier(8b)+Message Subtype Identifier(8b) = 27 bits
  // Satisfies radix^n = 2^27 = 134,217,728 >> 10^6 (NIST SP 800-38G minimum domain size)
  // No masking required: encrypted output is always a valid 11-bit APID and 8-bit ST/SST.
  static constexpr uint32_t STRUCT_IDENT_LEN  = 27;

  // Mission-representative APID table (11-bit values, all ≤ CCSDS_APID_MAX=2046).
  // Each entry represents a distinct application process (instrument/subsystem).
  // Values are mission-specific by design (CCSDS 133.0-B-2 §2.1.3).
  // Spread across 0–2046 to reflect realistic multi-instrument missions.
  static constexpr uint32_t APID_TABLE[]      = { 100,  200,  300,  400,  500,
                                                   600,  700,  800,  900, 1000,
                                                  1100, 1200, 1300, 1400, 1500,
                                                  1600, 1700, 1800, 1900, 2000};
  static constexpr uint32_t APID_TABLE_SIZE   = 20;

protected:
  void DoDispose (void) override;

private:
  void StartApplication (void) override;
  void StopApplication (void) override;

  void ScheduleTransmit (Time dt);
  void SendPacket (void);
  void HandleRead (Ptr<Socket> socket);

  // Actual packet transmission (may be called via Simulator::Schedule for delay injection)
  void TransmitPacket (std::vector<uint8_t> payload, Time sendTime, uint64_t cryptoNs);

  // Generate structured payload: identifier block + sensor data
  void GenerateStructuredPayload (std::vector<uint8_t>& payload);

  // Micro-benchmark FF1 on 9-digit identifier block for auto-calibration
  double CalibrateCost (bool proposed);

private:
  Ptr<Socket>  m_socket;
  Address      m_peerAddress;
  uint16_t     m_peerPort;

  uint32_t     m_packetSize;
  uint32_t     m_nPackets;
  Time         m_interval;
  uint32_t     m_sent;
  EventId      m_sendEvent;

  // Delay stats
  Time         m_totalAppDelay;

  // Crypto stats
  double       m_cryptoSumSec;
  double       m_cryptoMinSec;
  double       m_cryptoMaxSec;
  uint32_t     m_cryptoCount;

  // FF1 options
  bool         m_enableFf1;
  bool         m_useProposedFf1;
  bool         m_useYang2024;   // Yang et al. 2024 구조최적화 FF1 (비교군)
  bool         m_useAesGcm;     // AES-128-GCM mode (NIST SP 800-38D); mutually exclusive with FF1
  bool         m_useAesCtr;     // AES-128-CTR mode (NIST SP 800-38A); 0 length overhead, no auth tag
  bool         m_useAesCtrHdr;  // AES-128-CTR on SPP Primary Header only (6B); payload stays plaintext
  uint32_t     m_radix;
  uint32_t     m_minlen;
  std::string  m_tweakUtf8;
  std::string  m_keyHex;

  // Printing options
  bool         m_printCiphertext;
  uint32_t     m_printBytes;

  // 세션 기반 제안 FF1 엔진 (위성 패스 동안 재사용 → 사전 계산 효과)
  std::unique_ptr<ff1proposed::FF1Proposed> m_proposedSession;
  // 세션 기반 Yang2024 FF1 엔진 (비교군; 위성 패스 동안 재사용)
  std::unique_ptr<ff1yang::Ff1Yang2024> m_yangSession;

  // Structured payload mode: APID / Service Type Identifier / Message Subtype Identifier (PUS) + SensorData
  bool         m_useStructured;
  uint32_t     m_numDistinctApids;  // number of distinct APID values to simulate
  bool         m_fixedStSst;        // hold ServiceType/Subtype constant (isolate diffusion vs frequency-hiding)

  // Delay injection model: use pre-benchmarked cost instead of real crypto
  bool         m_useCostModel;
  double       m_costNistUs;    // NIST FF1 cost µs for 10-digit identifier (0 = auto-calibrate)
  double       m_costPropUs;   // Proposed FF1 cost µs for 10-digit identifier (0 = auto-calibrate)

  // Pre-encryption identifier fields (saved in GenerateStructuredPayload before any encryption).
  // Used by TransmitPacket() for AES-CTR/GCM mode to place the REAL APID/ST/SST in the
  // SPP Primary Header and PUS Secondary Header (AES-CTR/GCM encrypts the data field only;
  // the SPP/PUS header fields remain plaintext and are directly observable by an eavesdropper).
  uint32_t     m_pendingRealApid;
  uint8_t      m_pendingRealST;
  uint8_t      m_pendingRealSST;

  // PUS-C TM Secondary Header 길이 (2026-09-28 추가): 4 = 기존 단순화(기본값, 이전 결과와 동일),
  // 13 = ECSS-E-ST-70-41C TM Secondary Header (버전·시각기준 1 + ST 1 + SST 1 + Message Type Counter 2
  //      + Destination ID 2 + CUC 시각 4+2, P-field 없음)
  uint32_t     m_pusSecHdrLen;
  std::map<uint16_t, uint16_t> m_msgTypeCounter;   // 실제 (ST<<8 | SST) → message type counter (13 B 모드)

  // Cycle-walking (2026-09-28): 암호문 APID ∈ {0, 2047} 이면 재암호화 (속성 CycleWalkApid, 기본 false)
  bool         m_cycleWalkApid;
  uint64_t     m_cwPackets;      // FF1 구조화 암호화 패킷 수
  uint64_t     m_cwCallsTotal;   // FF1 암호화 호출 총수 (재암호화 포함)
  uint32_t     m_cwMaxCalls;     // 패킷당 최대 호출 수
};

} // namespace ns3

#endif // FF1_DELAY_UDP_CLIENT_H
