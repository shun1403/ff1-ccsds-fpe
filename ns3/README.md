# Optional: NS-3.35 files

The paper uses NS-3.35 only to check that the encrypted identifier block keeps the CCSDS Space Packet /
PUS-C format and parses at the receiver (Section V-B1). All timing results come from the stand-alone harnesses
in `bench/`, not from NS-3.

To use these files, copy them into an NS-3.35 tree together with the reference engines:

```bash
cp ns3/src/applications/model/* src/applications/model/*.h  <ns-3.35>/src/applications/model/
cp ns3/scratch/leo_ff1_std.cc <ns-3.35>/scratch/
```

and register `model/ff1-delay-udp-client.cc`, `model/ff1-delay-udp-sink.cc`, `model/ff1-timestamp-tag.cc` (sources) and
the corresponding headers plus `model/ff1-engine-*.h` in `src/applications/wscript`. Example run (real encryption,
exposure report):

```bash
build/scratch/leo_ff1_std --packetSize=128 --maxPackets=200 --radix=2 --minlen=27 --useStructured=true \
  --numApids=5 --reportExposure=true --enableFf1=true --useProposedFf1=false --useCostModel=false \
  --ns3::Ff1DelayUdpClient::PusSecHdrLen=13 --ns3::Ff1DelayUdpSink::PusSecHdrLen=13
```

The format check in the paper (Section V-B1) used the NIST FF1 reference engine (`--useProposedFf1=false`, the
default) with the 13-byte PUS-C secondary header; its output, from a trace-enabled build of the same scenario, is
`results/review_v2/pus13/logs/single_nist_hdr13.log` (no encryption: `single_noenc_hdr13.log`). The engine selected by
`--useProposedFf1=true` is our earlier variant (reference [16] of the paper), which computes a different
function from FF1 and is not used in the paper.
