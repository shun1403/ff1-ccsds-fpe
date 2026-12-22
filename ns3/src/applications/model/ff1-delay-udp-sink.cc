#include "ff1-delay-udp-sink.h"
#include "ns3/log.h"
#include "ns3/ipv4-address.h"
#include "ns3/inet-socket-address.h"
#include "ns3/socket.h"
#include "ns3/udp-socket-factory.h"
#include "ns3/simulator.h"
#include "ns3/packet.h"
#include "ns3/uinteger.h"
#include "ns3/boolean.h"
#include "ns3/string.h"
#include "ns3/seq-ts-header.h"

#include "ff1-timestamp-tag.h"
#include "ff1-engine-nist.h"
#include "ff1-engine-proposed.h"
#include "ff1-engine-yang2024.h"
#include <iostream>
#include <iomanip>
#include <cmath>
#include <chrono>
#include <algorithm>
#include <vector>

namespace ns3 {

NS_LOG_COMPONENT_DEFINE("Ff1DelayUdpSink");
NS_OBJECT_ENSURE_REGISTERED(Ff1DelayUdpSink);

TypeId
Ff1DelayUdpSink::GetTypeId(void)
{
  static TypeId tid = TypeId("ns3::Ff1DelayUdpSink")
    .SetParent<Application>()
    .SetGroupName("Applications")
    .AddConstructor<Ff1DelayUdpSink>()
    .AddAttribute ("OrigPayloadSize",
                   "Original application payload size (bytes) before encryption. "
                   "Used to compute length overhead of AES-GCM vs FF1.",
                   UintegerValue (0),
                   MakeUintegerAccessor (&Ff1DelayUdpSink::m_origPayloadSize),
                   MakeUintegerChecker<uint32_t> ())
    .AddAttribute ("ReportExposure",
                   "If true, report metadata exposure metrics (identifier diversity/entropy) "
                   "in StopApplication. Requires IdentLen > 0.",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_reportExposure),
                   MakeBooleanChecker ())
    .AddAttribute ("IdentLen",
                   "Number of leading payload bytes treated as the identifier block for "
                   "exposure analysis. 0 = disabled. Typically 9 for structured mode "
                   "(APID(3)+SubsysID(2)+InstrID(2)+CmdOp(2)).",
                   UintegerValue (0),
                   MakeUintegerAccessor (&Ff1DelayUdpSink::m_identLen),
                   MakeUintegerChecker<uint32_t> ())
    .AddAttribute ("UseAesCtrHdr",
                   "If true, AES-128-CTR decrypt the first 6 bytes (SPP Primary Header) "
                   "before parsing APID. Must match client UseAesCtrHdr and KeyHex.",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_useAesCtrHdr),
                   MakeBooleanChecker ())
    .AddAttribute ("KeyHex",
                   "AES-128 key hex (32 chars). Used for SPP Primary Header decryption "
                   "when UseAesCtrHdr=true, and for FF1 identifier decryption when DecryptFf1=true.",
                   StringValue ("000102030405060708090a0b0c0d0e0f"),
                   MakeStringAccessor (&Ff1DelayUdpSink::m_keyHex),
                   MakeStringChecker ())
    .AddAttribute ("DecryptFf1",
                   "If true, FF1-decrypt the 27-bit identifier (APID|ST|SST) at the sink "
                   "(decrypt-then-route) and measure receiver crypto time → full round-trip overhead. "
                   "Requires UseStructured=true and matching Radix/KeyHex/Tweak/UseProposedFf1.",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_decryptFf1),
                   MakeBooleanChecker ())
    .AddAttribute ("UseProposedFf1",
                   "FF1 engine for sink decryption: true=Proposed (session precompute), false=NIST.",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_useProposedFf1),
                   MakeBooleanChecker ())
    .AddAttribute ("UseYang2024",
                   "Use Yang et al. 2024 structural-optimization FF1 for sink decryption "
                   "(comparison arm). Overrides NIST/Proposed when true.",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_useYang2024),
                   MakeBooleanChecker ())
    .AddAttribute ("Radix",
                   "FF1 radix for sink decryption (2 for structured CCSDS identifier).",
                   UintegerValue (2),
                   MakeUintegerAccessor (&Ff1DelayUdpSink::m_radix),
                   MakeUintegerChecker<uint32_t> ())
    .AddAttribute ("Tweak",
                   "FF1 tweak (UTF-8) for sink decryption. Must match client.",
                   StringValue (""),
                   MakeStringAccessor (&Ff1DelayUdpSink::m_tweakUtf8),
                   MakeStringChecker ())
    .AddAttribute ("UseStructured",
                   "Structured CCSDS payload (identifier carried in SPP/PUS headers).",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_useStructured),
                   MakeBooleanChecker ())
    .AddAttribute ("PusSecHdrLen",
                   "PUS-C TM Secondary Header length in octets (4 = simplified, default; "
                   "13 = ECSS-E-ST-70-41C TM secondary header). Must match the client.",
                   UintegerValue (4),
                   MakeUintegerAccessor (&Ff1DelayUdpSink::m_pusSecHdrLen),
                   MakeUintegerChecker<uint32_t> (4, 13))
    .AddAttribute ("CycleWalkApid",
                   "Cycle-walking at the receiver: if the FF1-decrypted APID is 0 or 2047, decrypt again. "
                   "Must match the client. Default false.",
                   BooleanValue (false),
                   MakeBooleanAccessor (&Ff1DelayUdpSink::m_cycleWalkApid),
                   MakeBooleanChecker ());
  return tid;
}

Ff1DelayUdpSink::Ff1DelayUdpSink()
  : m_port(0),
    m_socket(0),
    m_totalRx(0),
    m_totalNetworkDelay(0.0),
    m_totalE2EDelay(0.0),
    m_totalCryptoTime(0.0),
    m_packetsWithCrypto(0),
    m_totalBytesRx(0),
    m_origPayloadSize(0),
    m_reportExposure(false),
    m_identLen(0),
    m_useAesCtrHdr(false),
    m_keyHex("000102030405060708090a0b0c0d0e0f"),
    m_decryptFf1(false),
    m_useProposedFf1(false),
    m_useYang2024(false),
    m_radix(2),
    m_tweakUtf8(""),
    m_useStructured(false),
    m_proposedSession(nullptr),
    m_totalDecryptTime(0.0),
    m_packetsDecrypted(0),
    m_pusSecHdrLen(4),
    m_cycleWalkApid(false),
    m_cwCallsTotal(0),
    m_cwMaxCalls(0)
{
  NS_LOG_FUNCTION(this);
}

Ff1DelayUdpSink::~Ff1DelayUdpSink()
{
  NS_LOG_FUNCTION(this);
}

void
Ff1DelayUdpSink::Setup(uint16_t port)
{
  m_port = port;
}

void
Ff1DelayUdpSink::DoDispose(void)
{
  NS_LOG_FUNCTION(this);
  m_socket = 0;
  Application::DoDispose();
}

void
Ff1DelayUdpSink::StartApplication(void)
{
  NS_LOG_FUNCTION(this);
  m_observedIds.clear();

  // 수신측 FF1 세션 사전 계산 (송신측과 동일: key, radix, n=27, tweak)
  if (m_decryptFf1 && m_useStructured && (m_useProposedFf1 || m_useYang2024))
  {
    try {
      auto key = ff1proposed::parse_key_hex(m_keyHex);
      std::vector<uint8_t> tweakBytes(m_tweakUtf8.begin(), m_tweakUtf8.end());
      if (m_useYang2024) {
        std::array<uint8_t,16> keyArr; std::copy(key.begin(), key.end(), keyArr.begin());
        m_yangSession = std::make_unique<ff1yang::Ff1Yang2024>(
            keyArr, m_radix, 27u /*STRUCT_IDENT_LEN*/, tweakBytes);
        std::cout << "[SINK-FF1] Decrypt session initialized (Yang2024, radix="
                  << m_radix << " n=27)\n";
      } else {
        m_proposedSession = std::make_unique<ff1proposed::FF1Proposed>(
            key, m_radix, 27u /*STRUCT_IDENT_LEN*/, tweakBytes);
        std::cout << "[SINK-FF1] Decrypt session initialized (Proposed, radix="
                  << m_radix << " n=27)\n";
      }
    } catch (const std::exception& e) {
      std::cout << "[SINK-FF1] Session init failed: " << e.what() << "\n";
      m_proposedSession.reset(); m_yangSession.reset();
    }
  }

  if (m_socket == 0)
  {
    TypeId tid = TypeId::LookupByName("ns3::UdpSocketFactory");
    m_socket = Socket::CreateSocket(GetNode(), tid);
    InetSocketAddress local = InetSocketAddress(Ipv4Address::GetAny(), m_port);
    m_socket->Bind(local);
  }
  m_socket->SetRecvCallback(MakeCallback(&Ff1DelayUdpSink::HandleRead, this));
}

void
Ff1DelayUdpSink::StopApplication(void)
{
  NS_LOG_FUNCTION(this);

  if (m_socket != 0)
  {
    m_socket->Close();
    m_socket->SetRecvCallback(MakeNullCallback<void, Ptr<Socket>>());
  }

  std::cout << "\n========================================\n";
  std::cout << "Server Statistics Summary\n";
  std::cout << "========================================\n";
  std::cout << "Total Packets Received: " << m_totalRx << "\n";

  if (m_totalRx > 0)
  {
    double avgE2E = m_totalE2EDelay / m_totalRx;
    double avgNetwork = m_totalNetworkDelay / m_totalRx;

    std::cout << "\nNetwork Performance:\n";
    std::cout << "  Avg E2E Delay:     " << std::setprecision(6) << std::fixed << avgE2E << " s\n";
    std::cout << "  Avg Network Delay: " << std::setprecision(6) << std::fixed << avgNetwork << " s\n";

    if (m_packetsWithCrypto > 0)
    {
      double avgCrypto = m_totalCryptoTime / m_packetsWithCrypto;
      double overhead = (avgCrypto / avgE2E) * 100.0;

      std::cout << "\nEncryption Impact:\n";
      std::cout << "  Encrypted Packets: " << m_packetsWithCrypto << "\n";
      std::cout << "  Avg Crypto Time:   " << std::setprecision(8) << avgCrypto << " s\n";
      std::cout << "  Crypto Overhead:   " << std::setprecision(4) << overhead << " %\n";
    }
    else
    {
      std::cout << "\nEncryption: Not used\n";
    }

    // ── 전체 구간(왕복) 오버헤드: 송신 암호화 + 수신 복호화 ──────────────────
    // avgE2E = network + sender_encrypt (tag T는 암호화 전 시각).
    // 수신측 복호화(decrypt-then-route)는 수신 후 발생 → E2E_full = avgE2E + avgDecrypt.
    if (m_decryptFf1 && m_packetsDecrypted > 0)
    {
      double avgEnc     = (m_packetsWithCrypto > 0)
                          ? m_totalCryptoTime / m_packetsWithCrypto : 0.0;
      double avgDecrypt = m_totalDecryptTime / m_packetsDecrypted;
      double e2eFull    = avgE2E + avgDecrypt;
      double overheadFull = ((avgEnc + avgDecrypt) / e2eFull) * 100.0;

      if (m_cycleWalkApid)
        std::cout << "[CYCLE-WALK RX] packets=" << m_packetsDecrypted << " ff1_calls=" << m_cwCallsTotal
                  << " re_decryptions=" << (m_cwCallsTotal - m_packetsDecrypted) << " max_calls_per_packet=" << m_cwMaxCalls << "\n";
      std::cout << "\nFull-Path (Round-Trip) Overhead:\n";
      std::cout << "  Decrypted Packets:    " << m_packetsDecrypted << "\n";
      std::cout << "  Avg Encrypt Time (TX):" << std::setprecision(8) << std::fixed << avgEnc << " s\n";
      std::cout << "  Avg Decrypt Time (RX):" << std::setprecision(8) << std::fixed << avgDecrypt << " s\n";
      std::cout << "  Round-Trip Crypto:    " << std::setprecision(8) << std::fixed
                << (avgEnc + avgDecrypt) << " s\n";
      std::cout << "  Full-Path E2E:        " << std::setprecision(6) << std::fixed << e2eFull << " s\n";
      std::cout << "  Full-Path Overhead:   " << std::setprecision(4) << std::fixed
                << overheadFull << " %\n";

      // Round-trip 정합성: 복원된 실제 APID 분포 (송신측 numApids 와 일치해야 함)
      std::cout << "  Recovered real APIDs (decrypt-then-route sanity): "
                << m_decryptedApids.size() << " distinct\n";
      std::vector<std::pair<uint32_t,uint32_t>> da;
      for (auto& kv : m_decryptedApids) da.push_back({kv.second, kv.first});
      std::sort(da.begin(), da.end(), [](auto&a, auto&b){return a.first>b.first;});
      for (size_t i = 0; i < std::min((size_t)10, da.size()); ++i)
        std::cout << "    APID=" << std::setw(4) << da[i].second
                  << " : " << da[i].first << " pkts\n";
    }

    // Length overhead report (AES-GCM adds 16-byte tag; FF1 adds 0)
    if (m_origPayloadSize > 0 && m_totalRx > 0)
    {
      uint64_t expectedBytes = (uint64_t)m_origPayloadSize * m_totalRx;
      int64_t  extraBytes    = (int64_t)m_totalBytesRx - (int64_t)expectedBytes;
      double   lengthOverhead = (double)extraBytes / (double)expectedBytes * 100.0;

      std::cout << "\nLength Overhead (bandwidth cost):\n";
      std::cout << "  Original payload/pkt : " << m_origPayloadSize << " B\n";
      std::cout << "  Avg received/pkt     : "
                << std::fixed << std::setprecision(1)
                << (double)m_totalBytesRx / m_totalRx << " B\n";
      std::cout << "  Extra bytes total    : " << extraBytes << " B\n";
      std::cout << "  Length Overhead      : "
                << std::fixed << std::setprecision(2) << lengthOverhead << " %\n";
      std::cout << "  (FF1-FPE would be    : 0.00 %)\n";
    }

    // ── Metadata exposure report ─────────────────────────────────────────
    if (m_reportExposure && m_identLen > 0 && !m_observedIds.empty())
    {
      uint32_t total = 0;
      for (auto& kv : m_observedIds) total += kv.second;

      double entropy = 0.0;
      for (auto& kv : m_observedIds)
      {
        double p = (double)kv.second / (double)total;
        if (p > 0.0) entropy -= p * std::log2(p);
      }

      std::cout << "\nMetadata Exposure Report:\n";
      std::cout << "  Identifier block length : " << m_identLen << " digits\n";
      std::cout << "  Distinct identifiers    : " << m_observedIds.size() << "\n";
      std::cout << "  Total packets observed  : " << total << "\n";
      std::cout << "  Observation entropy     : "
                << std::fixed << std::setprecision(4) << entropy << " bits\n";
      std::cout << "  (No-Enc: observed values reveal real subsystem identity)\n";
      std::cout << "  (FF1 active: values are encrypted — attacker cannot link to real IDs)\n";

      // Show top-5 observed identifier values
      // Check if identifiers are printable ASCII (e.g. FF1 mode) or binary (e.g. AES-CTR)
      bool isPrintable = true;
      for (auto& kv : m_observedIds)
        for (unsigned char c : kv.first)
          if (c < 0x20 || c > 0x7e) { isPrintable = false; break; }

      std::vector<std::pair<uint32_t,std::string>> sorted;
      for (auto& kv : m_observedIds) sorted.push_back({kv.second, kv.first});
      std::sort(sorted.begin(), sorted.end(),
                [](auto& a, auto& b){ return a.first > b.first; });
      std::cout << "  Format preserved (printable ASCII): " << (isPrintable ? "YES" : "NO (binary — AES-CTR/GCM)") << "\n";
      std::cout << "  Top identifier values observed:\n";
      for (size_t i = 0; i < std::min((size_t)5, sorted.size()); ++i)
      {
        if (isPrintable)
        {
          std::cout << "    \"" << sorted[i].second << "\" : "
                    << sorted[i].first << " pkts ("
                    << std::fixed << std::setprecision(1)
                    << 100.0 * sorted[i].first / total << "%)\n";
        }
        else
        {
          // Print as hex for binary (AES-CTR/GCM encrypted) identifiers
          std::cout << "    0x";
          for (unsigned char c : sorted[i].second)
            std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)c;
          std::cout << std::dec << " : " << sorted[i].first << " pkts ("
                    << std::fixed << std::setprecision(1)
                    << 100.0 * sorted[i].first / total << "%)\n";
        }
      }
    }

    // ── SPP Primary Header APID exposure report ──────────────────────────
    if (m_reportExposure && !m_observedPrimaryApids.empty())
    {
      uint32_t total = 0;
      for (auto& kv : m_observedPrimaryApids) total += kv.second;

      double entropy = 0.0;
      for (auto& kv : m_observedPrimaryApids)
      {
        double p = (double)kv.second / (double)total;
        if (p > 0.0) entropy -= p * std::log2(p);
      }

      std::cout << "\nSPP Primary Header Exposure:\n";
      std::cout << "  Distinct Primary Header APIDs : " << m_observedPrimaryApids.size() << "\n";
      std::cout << "  Primary Header entropy        : "
                << std::fixed << std::setprecision(4) << entropy << " bits\n";
      std::cout << "  (High entropy → field is encrypted or structurally diverse)\n";
      std::cout << "  (Low entropy  → APID pattern directly observable by eavesdropper)\n";
      std::vector<std::pair<uint32_t,uint32_t>> sortedApids;
      for (auto& kv : m_observedPrimaryApids) sortedApids.push_back({kv.second, kv.first});
      std::sort(sortedApids.begin(), sortedApids.end(),
                [](auto& a, auto& b){ return a.first > b.first; });
      std::cout << "  Observed Primary Header APIDs:\n";
      for (size_t i = 0; i < std::min((size_t)10, sortedApids.size()); ++i)
      {
        std::cout << "    APID=" << std::setw(4) << sortedApids[i].second
                  << " : " << sortedApids[i].first << " pkts ("
                  << std::fixed << std::setprecision(1)
                  << 100.0 * sortedApids[i].first / total << "%)\n";
      }
    }

    // ── PUS Secondary Header exposure report ─────────────────────────────
    if (m_reportExposure && (!m_observedSTs.empty() || !m_observedSSTs.empty()))
    {
      auto calcEntropy = [](const auto& map) -> double {
        uint32_t tot = 0;
        for (auto& kv : map) tot += kv.second;
        double h = 0.0;
        for (auto& kv : map) {
          double p = (double)kv.second / (double)tot;
          if (p > 0.0) h -= p * std::log2(p);
        }
        return h;
      };

      std::cout << "\nPUS Secondary Header Exposure:\n";
      std::cout << "  (High entropy → field is encrypted or structurally diverse)\n";
      std::cout << "  (Low entropy  → ST/SST pattern directly observable by eavesdropper)\n";

      if (!m_observedSTs.empty())
      {
        uint32_t tot = 0;
        for (auto& kv : m_observedSTs) tot += kv.second;
        std::cout << "  Service Type ID (ST):\n";
        std::cout << "    Distinct ST values : " << m_observedSTs.size() << "\n";
        std::cout << "    ST entropy         : "
                  << std::fixed << std::setprecision(4) << calcEntropy(m_observedSTs) << " bits\n";
        for (auto& kv : m_observedSTs)
          std::cout << "    ST=" << std::setw(3) << (uint32_t)kv.first
                    << " : " << kv.second << " pkts ("
                    << std::fixed << std::setprecision(1)
                    << 100.0 * kv.second / tot << "%)\n";
      }

      if (!m_observedSSTs.empty())
      {
        uint32_t tot = 0;
        for (auto& kv : m_observedSSTs) tot += kv.second;
        std::cout << "  Message Subtype ID (SST):\n";
        std::cout << "    Distinct SST values : " << m_observedSSTs.size() << "\n";
        std::cout << "    SST entropy         : "
                  << std::fixed << std::setprecision(4) << calcEntropy(m_observedSSTs) << " bits\n";
        for (auto& kv : m_observedSSTs)
          std::cout << "    SST=" << std::setw(3) << (uint32_t)kv.first
                    << " : " << kv.second << " pkts ("
                    << std::fixed << std::setprecision(1)
                    << 100.0 * kv.second / tot << "%)\n";
      }
    }
  }
  std::cout << "========================================\n";
}

void
Ff1DelayUdpSink::HandleRead(Ptr<Socket> socket)
{
  NS_LOG_FUNCTION(this << socket);
  Ptr<Packet> packet;
  Address from;

  while ((packet = socket->RecvFrom(from)))
  {
    Time now = Simulator::Now();
    SeqTsHeader seqTs;
    packet->RemoveHeader(seqTs);

    // ── SPP Primary Header (6 bytes) ─────────────────────────────────────
    // Parse and strip the CCSDS SPP Primary Header (CCSDS 133.0-B-2 §4.1.3).
    // Extract Primary Header APID (bits[5:15]) and Secondary Header Flag (bit[3] of byte 0).
    static constexpr uint32_t SPP_HDR_SIZE = 6;
    bool secHdrPresent = false;
    uint32_t rxTotal = packet->GetSize();
    // Hoisted so the FF1 decrypt step (below) can reassemble the 27-bit identifier
    // from Primary Header APID (11b) + PUS ST(8b) + SST(8b).
    uint32_t primaryApid = 0;
    uint8_t  encST = 0, encSST = 0;
    bool     haveApid = false, havePus = false;
    if (rxTotal >= SPP_HDR_SIZE)
    {
      uint8_t sppHdr[SPP_HDR_SIZE];
      packet->CopyData(sppHdr, SPP_HDR_SIZE);

      // AES-CTR-Hdr mode: decrypt the 6-byte Primary Header before parsing.
      // Counter = seqTs.GetSeq() (= m_sent at client, set via seqTs.SetSeq(m_sent)).
      if (m_useAesCtrHdr)
      {
        std::vector<uint8_t> encHdr(sppHdr, sppHdr + SPP_HDR_SIZE);
        auto decHdr = aesctr::CryptCtr(encHdr, seqTs.GetSeq(), m_keyHex);
        std::copy(decHdr.begin(), decHdr.end(), sppHdr);
      }

      primaryApid = ((sppHdr[0] & 0x07u) << 8) | sppHdr[1];
      secHdrPresent = (sppHdr[0] & 0x08u) != 0;  // bit 3 = Secondary Header Flag
      haveApid = true;
      m_observedPrimaryApids[primaryApid]++;
      packet->RemoveAtStart(SPP_HDR_SIZE);
    }

    // ── PUS Packet Secondary Header (4 B 단순화 또는 13 B 표준, 속성 PusSecHdrLen; ECSS-E-ST-70-41C §7.4.3.1) ──
    // Present only when SecHdrFlag=1 (structured FF1 or plaintext mode).
    // Layout: [PUS_VN+Spare(1B)][ServiceTypeID(1B)][MessageSubtypeID(1B)][Spare(1B)]
    if (secHdrPresent && packet->GetSize() >= m_pusSecHdrLen)
    {
      std::vector<uint8_t> pusHdr(m_pusSecHdrLen);
      packet->CopyData(pusHdr.data(), m_pusSecHdrLen);
      uint8_t st  = pusHdr[1];  // Service Type ID (8-bit, enumerated)
      uint8_t sst = pusHdr[2];  // Message Subtype ID (8-bit, enumerated)
      encST = st; encSST = sst; havePus = true;
      m_observedSTs[st]++;
      m_observedSSTs[sst]++;
      packet->RemoveAtStart(m_pusSecHdrLen);
    }

    // ── 수신측 FF1 복호화 (decrypt-then-route, 전체 구간 오버헤드) ─────────────
    // 와이어상 암호화된 27비트 = encAPID(11b) | encST(8b) | encSST(8b).
    // 재조합 → FF1 복호화 → 실제 APID/ST/SST 복원. CPU 시간을 실측해 누적.
    if (m_decryptFf1 && m_useStructured && haveApid && havePus)
    {
      uint32_t bitVal = ((primaryApid & 0x7FFu) << 16)
                      | ((uint32_t)encST  << 8)
                      | (uint32_t)encSST;
      auto cs = std::chrono::steady_clock::now();
      std::vector<uint32_t> digits(27);
      for (uint32_t i = 0; i < 27u; ++i)
        digits[i] = (bitVal >> (26u - i)) & 1u;

      // Cycle-walking (속성 CycleWalkApid, 기본 false): 복호 결과 APID 가 0/2047 이면 그 결과를 다시 복호.
      std::vector<uint32_t> real;
      uint32_t realApid = 0;
      uint32_t cwCalls = 0;
      do {
      ++cwCalls;
      if (m_useYang2024 && m_yangSession)
      {
        real = m_yangSession->decrypt(digits);
      }
      else if (m_useProposedFf1 && m_proposedSession)
      {
        real = m_proposedSession->decrypt(digits);
      }
      else
      {
        std::vector<uint8_t> keyv = ns3::ff1nist::ParseHex(m_keyHex);
        std::vector<uint8_t> tweakBytes(m_tweakUtf8.begin(), m_tweakUtf8.end());
        real = ns3::ff1nist::Ff1DecryptDigits(m_radix, keyv, tweakBytes, digits);
      }
      // 실제 APID 복원 (상위 11비트)
      realApid = 0;
      for (uint32_t i = 0; i < 11u; ++i) realApid = (realApid << 1u) | real[i];
      digits = real;
      } while (m_cycleWalkApid && (realApid == 0u || realApid == 2047u));
      m_cwCallsTotal += cwCalls;
      m_cwMaxCalls = std::max (m_cwMaxCalls, cwCalls);
      auto ce = std::chrono::steady_clock::now();

      m_totalDecryptTime += std::chrono::duration<double>(ce - cs).count();
      m_packetsDecrypted++;
      m_decryptedApids[realApid]++;
    }

    // Track received User Data Field bytes (after all headers removed)
    uint32_t rxBytes = packet->GetSize();
    m_totalBytesRx += rxBytes;

    Ff1TimestampTag tag;
    bool hasTag = packet->PeekPacketTag(tag);

    // ── E2E delay computation ─────────────────────────────────────────────
    // Use tag.GetSendTime() when available: this is T (before injected crypto delay),
    // so E2E = now - T = network_delay + crypto_delay (correct for both real and injected).
    // Fall back to seqTs.GetTs() for packets without tag.
    Time sendTime = hasTag ? tag.GetSendTime() : seqTs.GetTs();
    Time e2eDelay = now - sendTime;

    // ── Metadata exposure tracking ────────────────────────────────────────
    if (m_reportExposure && m_identLen > 0 && rxBytes >= m_identLen)
    {
      // Extract leading identifier bytes from payload (after SPP header already stripped)
      std::vector<uint8_t> buf(m_identLen, 0);
      packet->CopyData(buf.data(), m_identLen);
      std::string ident(buf.begin(), buf.end());
      m_observedIds[ident]++;
    }

    if (hasTag)
    {
      uint64_t cryptoNs = tag.GetCryptoNs();
      double cryptoSec = (double)cryptoNs / 1e9;
      Time networkDelay = e2eDelay - Seconds(cryptoSec);

      m_totalNetworkDelay += networkDelay.GetSeconds();
      m_totalE2EDelay += e2eDelay.GetSeconds();
      m_totalCryptoTime += cryptoSec;

      if (cryptoSec > 0)
        m_packetsWithCrypto++;

      std::cout << "[NETWORK] " << std::setprecision(6) << std::fixed
                << networkDelay.GetSeconds() << " s\n";
      std::cout << "[APP] E2E Delay = " << std::setprecision(6) << std::fixed
                << e2eDelay.GetSeconds() << " s\n";
    }
    else
    {
      m_totalNetworkDelay += e2eDelay.GetSeconds();
      m_totalE2EDelay += e2eDelay.GetSeconds();

      std::cout << "[NETWORK] " << std::setprecision(6) << std::fixed
                << e2eDelay.GetSeconds() << " s (no crypto)\n";
      std::cout << "[APP] E2E Delay = " << std::setprecision(6) << std::fixed
                << e2eDelay.GetSeconds() << " s\n";
    }

    m_totalRx++;
  }
}

} // namespace ns3
