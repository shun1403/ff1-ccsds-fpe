// src/applications/model/ff1-delay-udp-client.cc

#include "ff1-delay-udp-client.h"

#include "ns3/log.h"
#include "ns3/uinteger.h"
#include "ns3/boolean.h"
#include "ns3/double.h"
#include "ns3/string.h"
#include "ns3/inet-socket-address.h"
#include "ns3/udp-socket-factory.h"
#include "ns3/simulator.h"
#include "ns3/seq-ts-header.h"
#include "ns3/packet.h"
#include "ff1-timestamp-tag.h"

#include <chrono>
#include <iostream>
#include <iomanip>
#include <limits>
#include <cstdio>

#include "ff1-engine-nist.h"
#include "ff1-engine-proposed.h"
#include "ff1-engine-yang2024.h"
#include "ff1-engine-aesgcm.h"

namespace ns3 {

// Out-of-class definition for static constexpr (required before C++17 inline constexpr)
constexpr uint32_t Ff1DelayUdpClient::STRUCT_IDENT_LEN;

NS_LOG_COMPONENT_DEFINE ("Ff1DelayUdpClient");
NS_OBJECT_ENSURE_REGISTERED (Ff1DelayUdpClient);

TypeId
Ff1DelayUdpClient::GetTypeId (void)
{
  static TypeId tid =
    TypeId ("ns3::Ff1DelayUdpClient")
      .SetParent<Application> ()
      .SetGroupName ("Applications")
      .AddConstructor<Ff1DelayUdpClient> ()
      .AddAttribute ("RemoteAddress",
                     "The destination Address of the outbound packets",
                     AddressValue (),
                     MakeAddressAccessor (&Ff1DelayUdpClient::m_peerAddress),
                     MakeAddressChecker ())
      .AddAttribute ("RemotePort",
                     "The destination port of the outbound packets",
                     UintegerValue (9),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_peerPort),
                     MakeUintegerChecker<uint16_t> ())
      .AddAttribute ("PacketSize",
                     "Size of packets generated (payload only, ASCII digits).",
                     UintegerValue (64),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_packetSize),
                     MakeUintegerChecker<uint32_t> (2))
      .AddAttribute ("MaxPackets",
                     "The maximum number of packets the application will send",
                     UintegerValue (20),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_nPackets),
                     MakeUintegerChecker<uint32_t> (1))
      .AddAttribute ("Interval",
                     "The time to wait between packets",
                     TimeValue (Seconds (0.1)),
                     MakeTimeAccessor (&Ff1DelayUdpClient::m_interval),
                     MakeTimeChecker ())
      .AddAttribute ("EnableFf1",
                     "Enable FF1 encrypt for digit payload.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_enableFf1),
                     MakeBooleanChecker ())
      .AddAttribute ("UseProposedFf1",
                     "Use proposed FF1 (fixed-block streaming) instead of NIST FF1.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useProposedFf1),
                     MakeBooleanChecker ())
      .AddAttribute ("UseYang2024",
                     "Use Yang et al. 2024 structural-optimization FF1 (comparison arm). "
                     "Overrides NIST/Proposed selection when true.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useYang2024),
                     MakeBooleanChecker ())
      .AddAttribute ("UseAesGcm",
                     "Use AES-128-GCM (NIST SP 800-38D) instead of FF1. "
                     "Adds 16-byte authentication tag per packet (length overhead).",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useAesGcm),
                     MakeBooleanChecker ())
      .AddAttribute ("UseAesCtr",
                     "Use AES-128-CTR (NIST SP 800-38A) instead of FF1. "
                     "Zero length overhead (no auth tag); confidentiality only.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useAesCtr),
                     MakeBooleanChecker ())
      .AddAttribute ("UseAesCtrHdr",
                     "Use AES-128-CTR on SPP Primary Header only (6 bytes). "
                     "Payload stays plaintext; ground station decrypts header before routing. "
                     "Comparison target against FF1 header-field encryption.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useAesCtrHdr),
                     MakeBooleanChecker ())
      .AddAttribute ("Radix",
                     "FF1 radix (e.g., 10).",
                     UintegerValue (0),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_radix),
                     MakeUintegerChecker<uint32_t> ())
      .AddAttribute ("Minlen",
                     "FF1 minlen (app-level constraint; must satisfy radix^minlen>=1,000,000).",
                     UintegerValue (0),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_minlen),
                     MakeUintegerChecker<uint32_t> ())
      .AddAttribute ("TweakUtf8",
                     "FF1 tweak (utf-8 string).",
                     StringValue (""),   // empty allowed as default
                     MakeStringAccessor (&Ff1DelayUdpClient::m_tweakUtf8),
                     MakeStringChecker ())
      .AddAttribute ("KeyHex",
                     "AES-128 key hex (32 hex chars).",
                     StringValue ("000102030405060708090a0b0c0d0e0f"),
                     MakeStringAccessor (&Ff1DelayUdpClient::m_keyHex),
                     MakeStringChecker ())
      .AddAttribute ("PrintCiphertext",
                     "Print ciphertext (first PrintBytes bytes) each send.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_printCiphertext),
                     MakeBooleanChecker ())
      .AddAttribute ("PrintBytes",
                     "Bytes to print when PrintCiphertext is enabled.",
                     UintegerValue (64),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_printBytes),
                     MakeUintegerChecker<uint32_t> (1))
      // ── Structured payload ───────────────────────────────────────────────
      .AddAttribute ("UseStructured",
                     "Use structured payload per CCSDS 133.0-B-2 + ECSS-E-ST-70-41C (PUS-C): "
                     "APID(4 dec digits, 11-bit §4.1.3.3.4) + "
                     "Service Type Identifier(3, PUS §5.4.4) + Message Subtype Identifier(3, PUS §5.4.4) + SensorData. "
                     "FF1 encrypts only the 10-digit identifier block (format-preserving). "
                     "AES-CTR/GCM encrypt entire packet (transport protection).",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useStructured),
                     MakeBooleanChecker ())
      .AddAttribute ("NumDistinctApids",
                     "Number of distinct APID values to simulate (selected from APID_TABLE[], "
                     "max 20). APIDs are mission-assigned per CCSDS 133.0-B-2 §2.1.3; "
                     "all values satisfy APID <= 2046 (CCSDS_APID_MAX).",
                     UintegerValue (5),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_numDistinctApids),
                     MakeUintegerChecker<uint32_t> (1))
      .AddAttribute ("FixedStSst",
                     "Diffusion test: hold ServiceType/ServiceSubtype constant (=1) instead of "
                     "cycling them per packet. Isolates whether encrypted-APID entropy comes from "
                     "27-bit joint-encryption diffusion (ST/SST varying) vs frequency hiding.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_fixedStSst),
                     MakeBooleanChecker ())
      // ── Delay injection cost model ───────────────────────────────────────
      .AddAttribute ("UseCostModel",
                     "Use delay injection model (Simulator::Schedule) instead of real crypto. "
                     "Applies to FF1 modes; AES-CTR/GCM always use real crypto.",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_useCostModel),
                     MakeBooleanChecker ())
      .AddAttribute ("CostNistUs",
                     "NIST FF1 cost µs per packet for delay injection (0 = auto-calibrate at startup).",
                     DoubleValue (0.0),
                     MakeDoubleAccessor (&Ff1DelayUdpClient::m_costNistUs),
                     MakeDoubleChecker<double> (0.0))
      .AddAttribute ("CostPropUs",
                     "Proposed FF1 cost µs per packet for delay injection (0 = auto-calibrate at startup).",
                     DoubleValue (0.0),
                     MakeDoubleAccessor (&Ff1DelayUdpClient::m_costPropUs),
                     MakeDoubleChecker<double> (0.0))
      .AddAttribute ("PusSecHdrLen",
                     "PUS-C TM Secondary Header length in octets: 4 = simplified header used by earlier "
                     "results (default), 13 = ECSS-E-ST-70-41C TM secondary header "
                     "(version/time-ref 1 + service type 1 + message subtype 1 + message type counter 2 "
                     "+ destination ID 2 + CUC time 4+2 without P-field).",
                     UintegerValue (4),
                     MakeUintegerAccessor (&Ff1DelayUdpClient::m_pusSecHdrLen),
                     MakeUintegerChecker<uint32_t> (4, 13))
      .AddAttribute ("CycleWalkApid",
                     "Cycle-walking: if the FF1-encrypted APID (top 11 bits of the 27-bit identifier) is 0 or "
                     "2047 (idle), re-encrypt the ciphertext until it is not. Default false (earlier results).",
                     BooleanValue (false),
                     MakeBooleanAccessor (&Ff1DelayUdpClient::m_cycleWalkApid),
                     MakeBooleanChecker ());
  return tid;
}

Ff1DelayUdpClient::Ff1DelayUdpClient ()
  : m_socket (0),
    m_peerAddress (),
    m_peerPort (0),
    m_packetSize (64),
    m_nPackets (20),
    m_interval (Seconds (0.1)),
    m_sent (0),
    m_sendEvent (),
    m_totalAppDelay (Seconds (0)),
    m_cryptoSumSec (0.0),
    m_cryptoMinSec (std::numeric_limits<double>::infinity()),
    m_cryptoMaxSec (0.0),
    m_cryptoCount (0),
    m_enableFf1 (false),
    m_useProposedFf1 (false),
    m_useYang2024 (false),
    m_useAesGcm (false),
    m_useAesCtr (false),
    m_useAesCtrHdr (false),
    m_radix (0),
    m_minlen (0),
    m_tweakUtf8 (""),
    m_keyHex ("000102030405060708090a0b0c0d0e0f"),
    m_printCiphertext (false),
    m_printBytes (64),
    m_useStructured (false),
    m_numDistinctApids (5),
    m_fixedStSst (false),
    m_useCostModel (false),
    m_costNistUs (0.0),
    m_costPropUs (0.0),
    m_pendingRealApid (0),
    m_pendingRealST (0),
    m_pendingRealSST (0),
    m_pusSecHdrLen (4),
    m_cycleWalkApid (false),
    m_cwPackets (0),
    m_cwCallsTotal (0),
    m_cwMaxCalls (0)
{
}

Ff1DelayUdpClient::~Ff1DelayUdpClient ()
{
  m_socket = 0;
}

void
Ff1DelayUdpClient::SetRemote (Address ip, uint16_t port)
{
  m_peerAddress = ip;
  m_peerPort = port;
}

void
Ff1DelayUdpClient::DoDispose (void)
{
  Application::DoDispose ();
}

double
Ff1DelayUdpClient::CalibrateCost (bool proposed)
{
  static const int ITERS = 50;

  std::vector<uint8_t> testPayload (STRUCT_IDENT_LEN);
  for (uint32_t i = 0; i < STRUCT_IDENT_LEN; ++i)
    testPayload[i] = (uint8_t)('0' + (i & 1u));  // alternating "010101..." — valid for any radix ≥ 2

  std::vector<uint8_t> tweakBytes (m_tweakUtf8.begin (), m_tweakUtf8.end ());
  uint32_t radix = (m_radix != 0) ? m_radix : 10u;

  if (proposed)
  {
    try {
      auto key = ff1proposed::parse_key_hex (m_keyHex);
      ff1proposed::FF1Proposed session (key, radix, STRUCT_IDENT_LEN, tweakBytes);
      auto t0 = std::chrono::steady_clock::now ();
      for (int i = 0; i < ITERS; ++i)
      {
        std::vector<uint32_t> digits;
        digits.reserve (STRUCT_IDENT_LEN);
        for (uint8_t b : testPayload) digits.push_back ((uint32_t)(b - '0'));
        session.encrypt (digits);
      }
      auto t1 = std::chrono::steady_clock::now ();
      return std::chrono::duration<double, std::micro> (t1 - t0).count () / ITERS;
    } catch (...) {
      return 0.0;
    }
  }
  else
  {
    try {
      auto t0 = std::chrono::steady_clock::now ();
      for (int i = 0; i < ITERS; ++i)
      {
        auto tmp = testPayload;
        ns3::ff1nist::EncryptAsciiDigitBytesInPlace (tmp, radix, m_keyHex, tweakBytes);
      }
      auto t1 = std::chrono::steady_clock::now ();
      return std::chrono::duration<double, std::micro> (t1 - t0).count () / ITERS;
    } catch (...) {
      return 0.0;
    }
  }
}

void
Ff1DelayUdpClient::GenerateStructuredPayload (std::vector<uint8_t>& payload)
{
  // ── Structured payload: CCSDS 133.0-B-2 + ECSS-E-ST-70-41C (PUS-C) ────────
  // Layout (27 ASCII binary digit characters '0'/'1', then SensorData):
  //   payload[0:11]  APID(11 bits)         — SPP Primary Header §4.1.3.3.4
  //                                           11-bit binary field, 0–2046.
  //                                           Valid CCSDS range: 0–2046 (2047 reserved, §4.1.3.3.4.4)
  //   payload[11:19] Service Type Identifier(8 bits)  — PUS Secondary Header §7.4.3.1 (ECSS-E-ST-70-41C)
  //                                           enumerated, 8 bits (1–255): identifies PUS service
  //   payload[19:27] Message Subtype Identifier(8 bits)— PUS Secondary Header §7.4.3.1 (ECSS-E-ST-70-41C)
  //                                           enumerated, 8 bits (1–255): sub-operation within service
  //   payload[27:]   SensorData             — User Data Field, plaintext
  //
  // FF1 encrypts payload[0:27] as a single 27-bit block (radix=2, n=27).
  // 2^27 = 134,217,728 >> 10^6 (NIST SP 800-38G minimum). No masking needed.
  // AES-CTR/GCM encrypt the entire payload (transport protection).
  //
  // APID is selected from APID_TABLE[] — a set of mission-assigned values
  // (CCSDS 133.0-B-2 §2.1.3: "each space project establishes the allocation
  // of APIDs within its naming domain"). All values satisfy APID ≤ CCSDS_APID_MAX.

  uint32_t numApids = std::min (m_numDistinctApids, APID_TABLE_SIZE);
  numApids = std::max (numApids, 1u);

  // Select APID from the mission APID table (round-robin across packets)
  uint32_t apid = APID_TABLE[m_sent % numApids];

  // Validate: CCSDS 133.0-B-2 §4.1.3.3.4.4 — APID 2047 (all-ones) is reserved
  NS_ASSERT_MSG (apid <= CCSDS_APID_MAX,
                 "APID " << apid << " exceeds CCSDS maximum (2046) per CCSDS 133.0-B-2 §4.1.3.3.4.4");

  // PUS Secondary Header fields (ECSS-E-ST-70-41C §5.4.4)
  // Service Type Identifier: 8-bit (1–23 defined by PUS-C; 24–255 mission-specific)
  // Message Subtype Identifier: 8-bit (sub-operation within service, 1–255)
  // When FixedStSst is set, hold ST/SST constant so only APID varies across packets.
  uint32_t svcTypeId    = m_fixedStSst ? 1u : ((m_sent / 10) % 23 + 1);   // 1–23  (cycles through PUS service types)
  uint32_t msgSubtypeId = m_fixedStSst ? 1u : (m_sent % 255 + 1);          // 1–255 (cycles through sub-operations)

  // Build 27-bit binary identifier block: APID(11b) + ServiceType(8b) + ServiceSubtype(8b)
  // Encoded as 27 ASCII '0'/'1' characters, MSB first.
  // FF1 radix=2, n=27: encrypted output is also 27 ASCII '0'/'1' characters — always valid field values.
  uint32_t bitVal = ((apid & 0x7FFu) << 16)
                  | ((svcTypeId  & 0xFFu) << 8)
                  | (msgSubtypeId & 0xFFu);

  // Save plaintext values for TransmitPacket(): AES-CTR/GCM mode places the REAL APID/ST/SST
  // in the SPP Primary Header / PUS Secondary Header (those fields are not encrypted by CTR/GCM).
  m_pendingRealApid = apid & 0x7FFu;
  m_pendingRealST   = (uint8_t)(svcTypeId  & 0xFFu);
  m_pendingRealSST  = (uint8_t)(msgSubtypeId & 0xFFu);

  uint32_t identLen = std::min ((uint32_t)STRUCT_IDENT_LEN, m_packetSize);
  for (uint32_t i = 0; i < identLen; ++i)
    payload[i] = (uint8_t)('0' + ((bitVal >> (26u - i)) & 1u));

  // Sensor data: repeating byte pattern (User Data Field content)
  for (uint32_t i = identLen; i < m_packetSize; ++i)
    payload[i] = (uint8_t)(0x30u + ((m_sent + i) % 10u));
}

void
Ff1DelayUdpClient::StartApplication (void)
{
  NS_LOG_FUNCTION (this);

  m_sent = 0;
  m_totalAppDelay = Seconds (0);
  m_cryptoSumSec = 0.0;
  m_cryptoMinSec = std::numeric_limits<double>::infinity();
  m_cryptoMaxSec = 0.0;
  m_cryptoCount = 0;

  // Structured mode sanity check
  if (m_useStructured && m_packetSize < STRUCT_IDENT_LEN)
  {
    std::cout << "[STRUCTURED] WARN: packetSize=" << m_packetSize
              << " < STRUCT_IDENT_LEN=" << STRUCT_IDENT_LEN
              << " — falling back to raw mode\n";
    m_useStructured = false;
  }

  // 세션 사전 계산: 제안 FF1 엔진을 위성 패스 시작 시 1회 초기화
  // In structured mode: session initialized for 9-digit identifier block (n=STRUCT_IDENT_LEN)
  // In raw mode: session initialized for entire payload (n=m_packetSize)
  if (m_useProposedFf1 && m_enableFf1 && m_radix != 0)
  {
    uint32_t sessionN = m_useStructured ? STRUCT_IDENT_LEN : m_packetSize;
    if (sessionN >= 2)
    {
      try {
        auto key = ff1proposed::parse_key_hex (m_keyHex);
        std::vector<uint8_t> tweakBytes (m_tweakUtf8.begin (), m_tweakUtf8.end ());
        m_proposedSession = std::make_unique<ff1proposed::FF1Proposed> (
            key, m_radix, sessionN, tweakBytes);
        std::cout << "[PROPOSED-FF1] Session initialized: "
                  << "radix=" << m_radix << " n=" << sessionN
                  << (m_useStructured ? " (structured identifier block)" : " (full payload)")
                  << " b=" << m_proposedSession->b
                  << " tu=" << m_proposedSession->tu
                  << " tv=" << m_proposedSession->tv << "\n";
      } catch (const std::exception& e) {
        std::cout << "[PROPOSED-FF1] Session init failed: " << e.what () << "\n";
        m_proposedSession.reset ();
      }
    }
  }

  // 세션 사전 계산: Yang2024 FF1 엔진 (비교군) — 위성 패스 시작 시 1회 초기화
  if (m_useYang2024 && m_enableFf1 && m_radix != 0)
  {
    uint32_t sessionN = m_useStructured ? STRUCT_IDENT_LEN : m_packetSize;
    if (sessionN >= 2)
    {
      try {
        auto key = ff1proposed::parse_key_hex (m_keyHex);
        std::vector<uint8_t> tweakBytes (m_tweakUtf8.begin (), m_tweakUtf8.end ());
        std::array<uint8_t,16> keyArr; std::copy (key.begin (), key.end (), keyArr.begin ());
        m_yangSession = std::make_unique<ff1yang::Ff1Yang2024> (
            keyArr, m_radix, sessionN, tweakBytes);
        std::cout << "[YANG2024-FF1] Session initialized: radix=" << m_radix
                  << " n=" << sessionN << " b=" << m_yangSession->b << "\n";
      } catch (const std::exception& e) {
        std::cout << "[YANG2024-FF1] Session init failed: " << e.what () << "\n";
        m_yangSession.reset ();
      }
    }
  }

  // Auto-calibrate cost model if needed
  if (m_useCostModel && m_enableFf1 && m_radix != 0)
  {
    if (m_costNistUs <= 0.0)
    {
      m_costNistUs = CalibrateCost (false);
      std::cout << "[CALIBRATE] NIST FF1 10-digit identifier: "
                << std::fixed << std::setprecision (3) << m_costNistUs << " µs\n";
    }
    if (m_costPropUs <= 0.0)
    {
      m_costPropUs = CalibrateCost (true);
      std::cout << "[CALIBRATE] Proposed FF1 10-digit identifier: "
                << std::fixed << std::setprecision (3) << m_costPropUs << " µs\n";
    }
  }

  if (!m_socket)
  {
    TypeId tid = TypeId::LookupByName ("ns3::UdpSocketFactory");
    m_socket = Socket::CreateSocket (GetNode (), tid);
    m_socket->SetRecvCallback (MakeCallback (&Ff1DelayUdpClient::HandleRead, this));
  }

  // Connect expects Address
  if (InetSocketAddress::IsMatchingType (m_peerAddress))
  {
    InetSocketAddress remote = InetSocketAddress::ConvertFrom (m_peerAddress);
    remote.SetPort (m_peerPort);
    m_socket->Connect (remote);
  }
  else
  {
    m_socket->Connect (InetSocketAddress (Ipv4Address::ConvertFrom (m_peerAddress), m_peerPort));
  }

  // Selftest: only meaningful when user sets radix/minlen; and NIST check runs only for its key and empty tweak.
  if (m_radix != 0 && m_minlen != 0)
  {
    bool ok = ns3::ff1nist::RunFf1SelfTest(m_radix, m_minlen, m_tweakUtf8, m_keyHex, std::cout);
    if (!ok)
    {
      NS_LOG_ERROR ("FF1 selftest failed (non-conformant to NIST sample).");
    }
  }
  else
  {
    std::cout << "[FF1-SELFTEST] SKIP: radix/minlen not set\n";
  }

  ScheduleTransmit (Seconds (0.0));
}

void
Ff1DelayUdpClient::StopApplication(void)
{
  NS_LOG_FUNCTION(this);

  if (m_socket != 0)
  {
    m_socket->Close();
    m_socket->SetRecvCallback(MakeNullCallback<void, Ptr<Socket>>());
    m_socket = 0;
  }

  Simulator::Cancel(m_sendEvent);

  std::cout << "\n========================================\n";
  std::cout << "Client Statistics Summary\n";
  std::cout << "========================================\n";
  std::cout << "Total Packets Sent: " << m_sent << "\n";
  if (m_cycleWalkApid)
    std::cout << "[CYCLE-WALK] packets=" << m_cwPackets << " ff1_calls=" << m_cwCallsTotal
              << " re_encryptions=" << (m_cwCallsTotal - m_cwPackets) << " max_calls_per_packet=" << m_cwMaxCalls << "\n";

  if (m_cryptoCount > 0)
  {
    double avgCrypto = m_cryptoSumSec / m_cryptoCount;
    std::cout << "\nEncryption Statistics:\n";
    std::cout << "  Packets Encrypted: " << m_cryptoCount << "\n";
    std::cout << "  Avg Crypto Time:   " << std::setprecision(8) << avgCrypto << " s\n";
    std::cout << "  Min Crypto Time:   " << std::setprecision(8) << m_cryptoMinSec << " s\n";
    std::cout << "  Max Crypto Time:   " << std::setprecision(8) << m_cryptoMaxSec << " s\n";
    std::cout << "  Total Crypto Time: " << std::setprecision(8) << m_cryptoSumSec << " s\n";
    if (m_useCostModel)
      std::cout << "  (Cost model: delay injection, values are injected costs)\n";
  }
  else
  {
    std::cout << "\nEncryption: Disabled\n";
  }
  std::cout << "========================================\n";
}

void
Ff1DelayUdpClient::ScheduleTransmit (Time dt)
{
  NS_LOG_FUNCTION (this << dt);
  m_sendEvent = Simulator::Schedule (dt, &Ff1DelayUdpClient::SendPacket, this);
}

void
Ff1DelayUdpClient::TransmitPacket (std::vector<uint8_t> payload, Time sendTime, uint64_t cryptoNs)
{
  // Guard against post-stop calls (e.g., scheduled TransmitPacket fires after StopApplication)
  if (!m_socket) return;

  // ── CCSDS SPP Primary Header (CCSDS 133.0-B-2 §4.1.3), 6 octets ─────────
  // APID: first 11 bits of the 27-bit binary identifier block (radix=2 ASCII).
  // In FF1 mode: FF1-encrypted value — always valid 11-bit, no masking needed.
  // In plaintext mode: real APID — observable by any eavesdropper.
  //
  // PUS Packet Secondary Header is present when:
  //   structured mode + not AES — then SecHdrFlag=1 in byte 0,
  //   ST[8b] and SST[8b] are extracted from bits [11:19] and [19:27] of the ident block
  //   and placed in the PUS Secondary Header (ECSS-E-ST-70-41C §7.4.3.1, Figure 7-7).
  //   For AES modes the entire payload is opaque ciphertext — no structured split.

  bool hasPusSecHdr = (m_useStructured && !m_useAesGcm && !m_useAesCtr && !m_useAesCtrHdr
                       && payload.size () >= STRUCT_IDENT_LEN);

  uint32_t primaryApid = 0;
  uint8_t  encST = 0, encSST = 0;
  if (m_useStructured && payload.size () >= STRUCT_IDENT_LEN)
  {
    if (m_useAesCtr || m_useAesGcm || m_useAesCtrHdr)
    {
      // AES-CTR/GCM/CtrHdr: use pre-saved plaintext APID (set in GenerateStructuredPayload).
      // AES-CTR/GCM: APID goes into Primary Header as plaintext (threat model baseline).
      // AES-CTR-Hdr: APID goes into Primary Header, then the whole 6-byte header is encrypted.
      primaryApid = m_pendingRealApid;
      // hasPusSecHdr = false for these modes, so encST/encSST are unused here.
    }
    else
    {
      // FF1 or plaintext: payload contains binary ASCII ('0'/'1') — extract APID bits directly.
      // FF1 mode: bits are encrypted but remain valid binary → correct encrypted APID.
      // Plaintext mode: bits are real values → real APID placed in Primary Header.
      for (uint32_t i = 0; i < 11u; ++i)
        primaryApid = (primaryApid << 1u) | (uint32_t)(payload[i] - '0');
      if (hasPusSecHdr)
      {
        // Service Type ID: bits [11:19]
        for (uint32_t i = 11u; i < 19u; ++i)
          encST  = (uint8_t)((encST  << 1u) | (uint32_t)(payload[i] - '0'));
        // Message Subtype ID: bits [19:27]
        for (uint32_t i = 19u; i < 27u; ++i)
          encSST = (uint8_t)((encSST << 1u) | (uint32_t)(payload[i] - '0'));
      }
    }
  }

  // ── PUS TM Packet Secondary Header (simplified, 4 octets) ────────────────
  // Per ECSS-E-ST-70-41C §7.4.3.1 Figure 7-7:
  //   Byte 0: PUS Version Number(4b)=2 | Spacecraft Time Ref Status(4b)=0
  //   Byte 1: Service Type ID   (8b, enumerated) — FF1-encrypted or real
  //   Byte 2: Message Subtype ID (8b, enumerated) — FF1-encrypted or real
  //   Byte 3: Spare (for word alignment)
  std::vector<uint8_t> pusHdr;
  if (m_pusSecHdrLen == 13)
  {
    // ECSS-E-ST-70-41C §7.4.3.1 TM packet secondary header (13 octets):
    //   [0] PUS VN(4b)=2 | Spacecraft Time Ref Status(4b)=0   [1] Service Type ID   [2] Message Subtype ID
    //   [3..4] Message Type Counter (실제 (ST,SST)별 카운터, mod 2^16)   [5..6] Destination ID = 0
    //   [7..12] Time: CUC 4 octets coarse + 2 octets fine (P-field 없음) = 패킷 생성 시각 T (sendTime)
    uint16_t realType = (uint16_t)(((uint16_t)m_pendingRealST << 8) | m_pendingRealSST);
    uint16_t mtc = m_msgTypeCounter[realType]++;
    double t = sendTime.GetSeconds ();
    uint32_t coarse = (uint32_t)t;
    uint16_t fine = (uint16_t)((t - (double)coarse) * 65536.0);
    pusHdr = { (uint8_t)((2u << 4) | 0u), encST, encSST,
               (uint8_t)(mtc >> 8), (uint8_t)(mtc & 0xFFu),
               0u, 0u,
               (uint8_t)(coarse >> 24), (uint8_t)(coarse >> 16), (uint8_t)(coarse >> 8), (uint8_t)coarse,
               (uint8_t)(fine >> 8), (uint8_t)(fine & 0xFFu) };
  }
  else
  {
    pusHdr = { (uint8_t)((2u << 4) | 0u), encST, encSST, 0u };   // 기존 4 octet 단순화 헤더
  }

  // ── SPP Primary Header assembly ───────────────────────────────────────────
  uint8_t sppHdr[6] = {0};
  // Byte 0: PVN(3b)=000 | PacketType(1b)=0(TM) | SecHdrFlag(1b) | APID[10:8](3b)
  sppHdr[0] = (uint8_t)(((primaryApid >> 8) & 0x07u) | (hasPusSecHdr ? (1u << 3) : 0u));
  // Byte 1: APID[7:0]
  sppHdr[1] = (uint8_t)(primaryApid & 0xFFu);
  // Bytes 2-3: SeqFlags(2b)=11(unsegmented) | SeqCount(14b) = m_sent mod 16384
  uint16_t seqCtrl = (uint16_t)(0xC000u | (m_sent & 0x3FFFu));
  sppHdr[2] = (uint8_t)(seqCtrl >> 8);
  sppHdr[3] = (uint8_t)(seqCtrl & 0xFFu);
  // Bytes 4-5: Packet Data Length = (Packet Data Field octets) - 1
  //   With PUS SecHdr: PUS 헤더(4 또는 13 B) + SensorData(payload.size()-STRUCT_IDENT_LEN)
  //   Without: payload.size()
  uint32_t pktDataLen = hasPusSecHdr
    ? ((uint32_t)pusHdr.size () + payload.size () - STRUCT_IDENT_LEN)
    : payload.size ();
  uint16_t pdl = (uint16_t)(pktDataLen - 1u);
  sppHdr[4] = (uint8_t)(pdl >> 8);
  sppHdr[5] = (uint8_t)(pdl & 0xFFu);

  // ── Optionally encrypt SPP Primary Header (AES-CTR-Hdr mode) ────────────
  // AES-CTR is applied to the 6-byte sppHdr in-place before packet assembly.
  // The real encryption was already timed in SendPacket(); here we perform it again
  // to produce the actual ciphertext (SendPacket only measured timing on a dummy block).
  if (m_useAesCtrHdr)
  {
    std::vector<uint8_t> hdrVec(sppHdr, sppHdr + 6);
    auto encHdr = aesctr::CryptCtr(hdrVec, m_sent, m_keyHex);
    std::copy(encHdr.begin(), encHdr.end(), sppHdr);
  }

  // ── Assemble full packet ──────────────────────────────────────────────────
  std::vector<uint8_t> fullPkt;
  if (hasPusSecHdr)
  {
    // [SPP Primary Header 6B][PUS Secondary Header 4B 또는 13B][SensorData (payload[27:])]
    fullPkt.reserve (6u + pusHdr.size () + payload.size () - STRUCT_IDENT_LEN);
    fullPkt.insert (fullPkt.end (), sppHdr, sppHdr + 6);
    fullPkt.insert (fullPkt.end (), pusHdr.begin (), pusHdr.end ());
    fullPkt.insert (fullPkt.end (), payload.begin () + STRUCT_IDENT_LEN, payload.end ());
  }
  else
  {
    // [SPP Primary Header 6B][payload (unchanged)]
    fullPkt.reserve (6u + payload.size ());
    fullPkt.insert (fullPkt.end (), sppHdr, sppHdr + 6);
    fullPkt.insert (fullPkt.end (), payload.begin (), payload.end ());
  }

  Ptr<Packet> p = Create<Packet> (fullPkt.data (), fullPkt.size ());

  // Tag carries original send time (T, before injected delay) and crypto cost
  Ff1TimestampTag tag (sendTime, cryptoNs);
  p->AddPacketTag (tag);

  // SeqTsHeader captures Simulator::Now() (= T+cost in delay injection, = T in real crypto)
  // The sink uses tag.GetSendTime() for E2E computation to include injected delay correctly
  SeqTsHeader seqTs;
  seqTs.SetSeq (m_sent);
  p->AddHeader (seqTs);

  // Update crypto stats (from injected cost or real crypto cost passed via cryptoNs)
  if (cryptoNs > 0)
  {
    double cryptoSec = (double)cryptoNs / 1e9;
    m_cryptoSumSec += cryptoSec;
    m_cryptoMinSec = std::min (m_cryptoMinSec, cryptoSec);
    m_cryptoMaxSec = std::max (m_cryptoMaxSec, cryptoSec);
    m_cryptoCount++;
  }

  m_socket->Send (p);
  ++m_sent;

  if (m_sent < m_nPackets)
    ScheduleTransmit (m_interval);
}

void
Ff1DelayUdpClient::SendPacket(void)
{
  NS_LOG_FUNCTION(this);

  // ── Generate payload ─────────────────────────────────────────────────────
  std::vector<uint8_t> payload (m_packetSize);

  if (m_useStructured)
    GenerateStructuredPayload (payload);
  else
    for (uint32_t i = 0; i < m_packetSize; ++i)
      payload[i] = (uint8_t)('0' + ((m_sent + i) % 10));

  Time sendTime = Simulator::Now ();  // T (before any crypto delay)

  // ── Delay injection mode (FF1 only) ──────────────────────────────────────
  // Real AES-CTR/GCM always use actual crypto (they are very fast and serve as baseline)
  if (m_useCostModel && m_enableFf1 && m_radix != 0)
  {
    double costUs = m_useProposedFf1 ? m_costPropUs : m_costNistUs;
    if (costUs <= 0.0) costUs = 1.0;  // fallback: 1 µs minimum
    uint64_t cryptoNs = (uint64_t)(costUs * 1000.0);

    std::cout << "[COST-MODEL] "
              << (m_useProposedFf1 ? "Proposed FF1" : "NIST FF1")
              << " " << std::fixed << std::setprecision(3) << costUs << " µs (injected)\n";

    // Schedule actual packet transmission after simulated crypto delay
    // sendTime = T is captured now (before delay) — sink uses this for full E2E
    Simulator::Schedule (MicroSeconds (costUs),
                         &Ff1DelayUdpClient::TransmitPacket, this,
                         payload, sendTime, cryptoNs);
    return;  // TransmitPacket will call ScheduleTransmit
  }

  // ── AES-128-GCM path (NIST SP 800-38D) ──────────────────────────────────
  if (m_useAesGcm)
  {
    auto cpuStart = std::chrono::steady_clock::now();
    payload = aesgcm::EncryptGcm(payload, m_sent, m_keyHex);
    auto cpuEnd = std::chrono::steady_clock::now();
    double cryptoSec = std::chrono::duration<double>(cpuEnd - cpuStart).count();

    std::cout << "[CRYPTO-GCM] " << std::setprecision(8) << cryptoSec
              << " s  payload=" << m_packetSize
              << "B → transmitted=" << payload.size() << "B"
              << "  tag_overhead=16B\n";

    TransmitPacket (payload, sendTime, (uint64_t)(cryptoSec * 1e9));
    return;
  }

  // ── AES-128-CTR Header path: encrypt SPP Primary Header (6B) only ────────
  // Payload is transmitted in plaintext; only the 6-byte Primary Header is
  // AES-CTR encrypted. Ground station decrypts header before APID-based routing.
  // This is the "decrypt-then-route" comparison target against FF1.
  if (m_useAesCtrHdr)
  {
    // Time just the 6-byte AES-CTR operation (1 AES block)
    std::vector<uint8_t> dummy(6, 0);
    auto cpuStart = std::chrono::steady_clock::now();
    aesctr::CryptCtr(dummy, m_sent, m_keyHex);
    auto cpuEnd = std::chrono::steady_clock::now();
    double cryptoSec = std::chrono::duration<double>(cpuEnd - cpuStart).count();

    std::cout << "[CRYPTO-CTR-HDR] " << std::setprecision(8) << cryptoSec
              << " s  header=6B (payload plaintext)\n";

    TransmitPacket(payload, sendTime, (uint64_t)(cryptoSec * 1e9));
    return;
  }

  // ── AES-128-CTR path (NIST SP 800-38A) ──────────────────────────────────
  if (m_useAesCtr)
  {
    auto cpuStart = std::chrono::steady_clock::now();
    payload = aesctr::CryptCtr(payload, m_sent, m_keyHex);
    auto cpuEnd = std::chrono::steady_clock::now();
    double cryptoSec = std::chrono::duration<double>(cpuEnd - cpuStart).count();

    std::cout << "[CRYPTO-CTR] " << std::setprecision(8) << cryptoSec
              << " s  payload=" << m_packetSize
              << "B → transmitted=" << payload.size() << "B"
              << "  tag_overhead=0B\n";

    TransmitPacket (payload, sendTime, (uint64_t)(cryptoSec * 1e9));
    return;
  }

  // ── FF1 path (real crypto, no delay injection) ───────────────────────────
  if (m_enableFf1 && m_radix != 0 && (m_minlen != 0 || m_useStructured))
  {
    std::vector<uint8_t> tweakBytes (m_tweakUtf8.begin(), m_tweakUtf8.end());
    double cryptoSec = 0.0;
    auto cpuStart = std::chrono::steady_clock::now();

    if (m_useStructured)
    {
      // Encrypt ONLY the 9-digit identifier block (format-preserving)
      // Sensor data [STRUCT_IDENT_LEN:] remains in plaintext
      uint32_t identLen = std::min (STRUCT_IDENT_LEN, m_packetSize);

      // Cycle-walking (2026-09-28, 속성 CycleWalkApid, 기본 false): 암호문 APID(상위 11비트)가 0 또는 2047
      // (Idle Packet 예약)이면 암호문을 다시 암호화한다. 측정 구간(cpuStart~cpuEnd)에 반복 호출이 포함된다.
      uint32_t cwCalls = 0;
      auto apidOf = [&] () { uint32_t a = 0; for (uint32_t i = 0; i < 11u && i < identLen; ++i) a = (a << 1u) | (uint32_t)(payload[i] - '0'); return a; };
      do {
      ++cwCalls;
      if (m_useYang2024 && m_yangSession)
      {
        // Yang2024 구조최적화 FF1 세션 (P 사전계산 + 정수 Feistel + 청크 변환)
        std::vector<uint32_t> digits;
        digits.reserve (identLen);
        for (uint32_t i = 0; i < identLen; ++i)
          digits.push_back ((uint32_t)(payload[i] - '0'));
        auto result = m_yangSession->encrypt (digits);
        for (uint32_t i = 0; i < identLen; ++i)
          payload[i] = (uint8_t)('0' + result[i]);
      }
      else if (m_useProposedFf1 && m_proposedSession)
      {
        // Proposed FF1 session (precomputed P_block + T_block[0..9])
        std::vector<uint32_t> digits;
        digits.reserve (identLen);
        for (uint32_t i = 0; i < identLen; ++i)
          digits.push_back ((uint32_t)(payload[i] - '0'));
        auto result = m_proposedSession->encrypt (digits);
        for (uint32_t i = 0; i < identLen; ++i)
          payload[i] = (uint8_t)('0' + result[i]);
      }
      else
      {
        // NIST FF1 (or proposed fallback) on identifier block
        std::vector<uint8_t> identBlock (payload.begin(), payload.begin() + identLen);
        ns3::ff1nist::EncryptAsciiDigitBytesInPlace (identBlock, m_radix, m_keyHex, tweakBytes);
        std::copy (identBlock.begin(), identBlock.end(), payload.begin());
      }
      } while (m_cycleWalkApid && identLen >= 11u && (apidOf () == 0u || apidOf () == 2047u));
      m_cwPackets++;
      m_cwCallsTotal += cwCalls;
      m_cwMaxCalls = std::max (m_cwMaxCalls, cwCalls);
    }
    else
    {
      // Raw mode: encrypt entire payload
      if (m_useProposedFf1)
      {
        if (m_proposedSession)
        {
          std::vector<uint32_t> digits;
          digits.reserve (payload.size());
          for (uint8_t b : payload)
            digits.push_back ((uint32_t)(b - '0'));
          auto result = m_proposedSession->encrypt (digits);
          for (size_t idx = 0; idx < payload.size(); ++idx)
            payload[idx] = (uint8_t)('0' + result[idx]);
        }
        else
        {
          ff1proposed::EncryptAsciiDigitBytesInPlace (payload, m_radix, m_keyHex, tweakBytes);
        }
      }
      else
      {
        try
        {
          ff1proposed::Big chk = ff1proposed::pow_radix(m_radix, m_minlen);
          if (ff1proposed::cmp_big(chk, ff1proposed::Big(1000000ull)) < 0)
            std::cout << "[FF1] WARN: radix^minlen < 1,000,000 (minlen too small)\n";
        }
        catch (...) {}
        ns3::ff1nist::EncryptAsciiDigitBytesInPlace (payload, m_radix, m_keyHex, tweakBytes);
      }
    }

    auto cpuEnd = std::chrono::steady_clock::now();
    cryptoSec = std::chrono::duration<double>(cpuEnd - cpuStart).count();

    std::cout << "[CRYPTO-FF1] " << std::setprecision(8) << cryptoSec << " s"
              << (m_useStructured ? " (identifier block only)" : " (full payload)") << "\n";

    if (m_printCiphertext)
    {
      uint32_t pb = std::min (m_printBytes, (uint32_t)payload.size());
      std::string s (payload.begin(), payload.begin() + pb);
      std::cout << "[FF1-CIPHER] " << s << "\n";
    }

    TransmitPacket (payload, sendTime, (uint64_t)(cryptoSec * 1e9));
    return;
  }

  // ── No encryption ────────────────────────────────────────────────────────
  TransmitPacket (payload, sendTime, 0);
}

void
Ff1DelayUdpClient::HandleRead (Ptr<Socket> socket)
{
  Ptr<Packet> packet;
  Address from;

  while ((packet = socket->RecvFrom (from)))
  {
    SeqTsHeader seqTs;
    packet->RemoveHeader (seqTs);
    Time tx = seqTs.GetTs ();
    Time delay = Simulator::Now () - tx;
    m_totalAppDelay += delay;

    std::cout << "[APP] End-to-End Delay = " << std::fixed << std::setprecision(6) << delay.GetSeconds() << " s\n";
  }
}

} // namespace ns3
