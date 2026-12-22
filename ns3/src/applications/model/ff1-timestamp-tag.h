// ff1-timestamp-tag.h
#pragma once

#include "ns3/tag.h"
#include "ns3/nstime.h"
#include "ns3/type-id.h"

namespace ns3 {

class Ff1TimestampTag : public Tag
{
public:
  Ff1TimestampTag ();
  explicit Ff1TimestampTag (Time sendTime, uint64_t cryptoNs);

  static TypeId GetTypeId (void);
  virtual TypeId GetInstanceTypeId (void) const override;

  virtual uint32_t GetSerializedSize (void) const override;
  virtual void Serialize (TagBuffer i) const override;
  virtual void Deserialize (TagBuffer i) override;
  virtual void Print (std::ostream &os) const override;

  void SetSendTime (Time t);
  Time GetSendTime () const;

  void SetCryptoNs (uint64_t ns);
  uint64_t GetCryptoNs () const;

private:
  int64_t  m_sendTimeNs;   // Simulator time (ns)
  uint64_t m_cryptoNs;     // measured CPU crypto time (ns)
};

} // namespace ns3
