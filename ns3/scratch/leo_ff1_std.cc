#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/applications-module.h"
#include "ns3/ff1-delay-udp-client.h"
#include "ns3/ff1-delay-udp-sink.h"
using namespace ns3;
NS_LOG_COMPONENT_DEFINE("LeoFf1Std");
int main(int argc, char *argv[])
{
  uint32_t radix = 2;
  uint32_t minlen = 27;
  std::string tweak = "";
  std::string keyHex = "000102030405060708090a0b0c0d0e0f";
  bool enableFf1 = true;
  bool useProposedFf1 = false;
  bool useYang2024 = false;  // Yang et al. 2024 구조최적화 FF1 (비교군)
  bool decryptFf1 = false;   // sink-side FF1 decrypt → full round-trip overhead
  bool useAesGcm    = false;
  bool useAesCtr    = false;
  bool useAesCtrHdr = false;  // AES-CTR on SPP Primary Header only (6B)
  double interval = 0.1;
  bool printCiphertext = false;
  uint32_t printBytes = 64;
  uint32_t packetSize = 64;
  uint32_t maxPackets = 20;
  // LEO satellite link parameters (realistic values)
  // Delay: 5 ms one-way propagation — Starlink-class LEO (~550 km altitude, 45° elevation)
  //        Range: 1.8–9 ms (Starlink 550 km); 2.6–8 ms (Iridium 781 km)
  // DataRate: 1 Mbps — S-band LEO IoT/small-satellite downlink
  //           Range: UHF 9.6–19.2 kbps (CubeSat), S-band 1–15 Mbps, X-band 50–100 Mbps
  std::string linkDelay  = "5ms";
  std::string dataRate   = "1Mbps";
  // ── Structured payload parameters ────────────────────────────────────────
  // useStructured=true: payload = APID(3)+SubsysID(2)+InstrID(2)+CmdOp(2)+SensorData(N)
  //   FF1 encrypts only the 9-digit identifier block (format-preserving)
  //   AES-CTR/GCM encrypt entire packet as usual (transport-layer baseline)
  bool     useStructured  = false;
  uint32_t numApids       = 5;     // number of distinct APID values to rotate
  bool     fixedStSst     = false; // hold ST/SST constant to isolate diffusion effect
  bool     reportExposure = false; // report metadata exposure metrics at sink
  // ── Delay injection cost model ────────────────────────────────────────────
  // useCostModel=true: FF1 crypto replaced by Simulator::Schedule(MicroSeconds(cost))
  //   costNistUs / costPropUs: µs per packet (0 = auto-calibrate at startup)
  bool   useCostModel = false;
  double costNistUs   = 0.0;
  double costPropUs   = 0.0;

  CommandLine cmd(__FILE__);
  cmd.AddValue("radix", "FF1 radix (e.g., 10)", radix);
  cmd.AddValue("minlen", "FF1 minlen", minlen);
  cmd.AddValue("tweak", "FF1 tweak (utf8). Empty means empty tweak.", tweak);
  cmd.AddValue("keyHex", "AES-128 key hex (32 chars)", keyHex);
  cmd.AddValue("enableFf1", "Enable FF1 encryption", enableFf1);
  cmd.AddValue("useProposedFf1", "Use proposed FF1 (fixed-block streaming) instead of NIST FF1", useProposedFf1);
  cmd.AddValue("useYang2024", "Use Yang et al. 2024 structural-optimization FF1 (comparison arm)", useYang2024);
  cmd.AddValue("decryptFf1", "Sink-side FF1 decrypt (decrypt-then-route): measure full round-trip overhead", decryptFf1);
  cmd.AddValue("useAesGcm", "Use AES-128-GCM instead of FF1 (adds 16-byte tag per packet)", useAesGcm);
  cmd.AddValue("useAesCtr",    "Use AES-128-CTR instead of FF1 (zero length overhead, no auth tag)", useAesCtr);
  cmd.AddValue("useAesCtrHdr", "Use AES-128-CTR on SPP Primary Header only (6B); payload plaintext", useAesCtrHdr);
  cmd.AddValue("interval", "Packet interval (seconds)", interval);
  cmd.AddValue("printCiphertext", "Print FF1 ciphertext", printCiphertext);
  cmd.AddValue("printBytes", "Bytes to print when printing ciphertext", printBytes);
  cmd.AddValue("packetSize", "Payload bytes (digits ASCII)", packetSize);
  cmd.AddValue("maxPackets", "Number of packets", maxPackets);
  cmd.AddValue("linkDelay",  "One-way propagation delay (e.g., 5ms for LEO, 270ms for GEO)", linkDelay);
  cmd.AddValue("dataRate",   "Link data rate (e.g., 1Mbps for S-band, 19200bps for UHF)", dataRate);
  // Structured payload
  cmd.AddValue("useStructured",  "Structured payload: APID+SubsysID+InstrID+CmdOp+Sensor (FF1 on ident block only)", useStructured);
  cmd.AddValue("numApids",       "Number of distinct APID values in structured mode", numApids);
  cmd.AddValue("fixedStSst",     "Hold ServiceType/Subtype constant (isolate diffusion vs frequency-hiding)", fixedStSst);
  cmd.AddValue("reportExposure", "Report metadata exposure entropy at sink", reportExposure);
  // Delay injection
  cmd.AddValue("useCostModel",   "Delay injection model for FF1 (true) vs real crypto (false)", useCostModel);
  cmd.AddValue("costNistUs",     "NIST FF1 cost µs per packet (0=auto-calibrate)", costNistUs);
  cmd.AddValue("costPropUs",     "Proposed FF1 cost µs per packet (0=auto-calibrate)", costPropUs);
  cmd.Parse(argc, argv);
  // Compute simulation stop time dynamically:
  //   client starts at 0.1 s, sends maxPackets packets every interval seconds,
  //   last packet arrives at sink after one-way propagation delay.
  //   sinkStop = transmission window + 0.5 s (ensures StopApplication fires before Simulator::Stop)
  //   simStop  = sinkStop + 1.0 s  (Simulator halts 1 s after sink so summary can print)
  double sinkStop = 0.2 + maxPackets * interval + 0.5;
  double simStop  = sinkStop + 1.0;
  NodeContainer nodes;
  nodes.Create(2);
  PointToPointHelper p2p;
  p2p.SetDeviceAttribute("DataRate", StringValue(dataRate));
  p2p.SetChannelAttribute("Delay", StringValue(linkDelay));
  NetDeviceContainer devs = p2p.Install(nodes);
  InternetStackHelper stack;
  stack.Install(nodes);
  Ipv4AddressHelper ipv4;
  ipv4.SetBase("10.1.1.0", "255.255.255.0");
  Ipv4InterfaceContainer ifs = ipv4.Assign(devs);
  uint16_t port = 9000;
  Ptr<Ff1DelayUdpSink> sink = CreateObject<Ff1DelayUdpSink>();
  sink->Setup(port);
  // OrigPayloadSize: 0 in structured mode (identifier block moves to SPP/PUS headers,
  // so "received" user-data field is packetSize-27B — would give misleading -21% overhead).
  // Only set for non-structured mode (AES-GCM adds +16B, AES-CTR adds 0B vs plain).
  sink->SetAttribute("OrigPayloadSize", UintegerValue(useStructured ? 0u : packetSize));
  sink->SetAttribute("ReportExposure",  BooleanValue(reportExposure));
  sink->SetAttribute("UseAesCtrHdr",    BooleanValue(useAesCtrHdr));
  sink->SetAttribute("KeyHex",          StringValue(keyHex));
  // 수신측 FF1 복호화(전체 구간 오버헤드) 설정 — 송신측과 동일 파라미터
  sink->SetAttribute("DecryptFf1",      BooleanValue(decryptFf1 && enableFf1 && useStructured));
  sink->SetAttribute("UseProposedFf1",  BooleanValue(useProposedFf1));
  sink->SetAttribute("UseYang2024",     BooleanValue(useYang2024));
  sink->SetAttribute("Radix",           UintegerValue(radix));
  sink->SetAttribute("Tweak",           StringValue(tweak));
  sink->SetAttribute("UseStructured",   BooleanValue(useStructured));
  // IdentLen: 0 in structured mode — identifier fields are now tracked from
  // SPP Primary Header (APID) and PUS Secondary Header (ST/SST), not User Data Field.
  sink->SetAttribute("IdentLen", UintegerValue(0u));
  nodes.Get(1)->AddApplication(sink);
  sink->SetStartTime(Seconds(0.0));
  sink->SetStopTime(Seconds(sinkStop));
  Ptr<Ff1DelayUdpClient> client = CreateObject<Ff1DelayUdpClient>();
  Address remote = InetSocketAddress(ifs.GetAddress(1), port);
  client->SetAttribute("RemoteAddress", AddressValue(remote));
  client->SetAttribute("RemotePort", UintegerValue(port));
  client->SetAttribute("PacketSize", UintegerValue(packetSize));
  client->SetAttribute("MaxPackets", UintegerValue(maxPackets));
  client->SetAttribute("Interval", TimeValue(Seconds(interval)));
  client->SetAttribute("EnableFf1", BooleanValue(enableFf1));
  client->SetAttribute("UseProposedFf1", BooleanValue(useProposedFf1));
  client->SetAttribute("UseYang2024", BooleanValue(useYang2024));
  client->SetAttribute("UseAesGcm",    BooleanValue(useAesGcm));
  client->SetAttribute("UseAesCtr",    BooleanValue(useAesCtr));
  client->SetAttribute("UseAesCtrHdr", BooleanValue(useAesCtrHdr));
  client->SetAttribute("Radix", UintegerValue(radix));
  client->SetAttribute("Minlen", UintegerValue(minlen));
  client->SetAttribute("TweakUtf8", StringValue(tweak));
  client->SetAttribute("KeyHex", StringValue(keyHex));
  client->SetAttribute("PrintCiphertext", BooleanValue(printCiphertext));
  client->SetAttribute("PrintBytes", UintegerValue(printBytes));
  // Structured payload
  client->SetAttribute("UseStructured", BooleanValue(useStructured));
  client->SetAttribute("NumDistinctApids", UintegerValue(numApids));
  client->SetAttribute("FixedStSst", BooleanValue(fixedStSst));
  // Delay injection cost model
  client->SetAttribute("UseCostModel", BooleanValue(useCostModel));
  client->SetAttribute("CostNistUs", DoubleValue(costNistUs));
  client->SetAttribute("CostPropUs", DoubleValue(costPropUs));
  nodes.Get(0)->AddApplication(client);
  client->SetStartTime(Seconds(0.1));
  client->SetStopTime(Seconds(simStop));
  Simulator::Stop(Seconds(simStop));
  Simulator::Run();
  Simulator::Destroy();
  return 0;
}
