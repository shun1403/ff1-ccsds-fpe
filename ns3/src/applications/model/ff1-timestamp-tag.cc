// ff1-timestamp-tag.cc

#include "ff1-timestamp-tag.h"
#include "ns3/log.h"

namespace ns3 {

NS_LOG_COMPONENT_DEFINE ("Ff1TimestampTag");
NS_OBJECT_ENSURE_REGISTERED (Ff1TimestampTag);

Ff1TimestampTag::Ff1TimestampTag ()
  : m_sendTimeNs (0),
    m_cryptoNs (0)
{
}

Ff1TimestampTag::Ff1TimestampTag (Time sendTime, uint64_t cryptoNs)
  : m_sendTimeNs (sendTime.GetNanoSeconds ()),
    m_cryptoNs (cryptoNs)
{
}

TypeId
Ff1TimestampTag::GetTypeId (void)
{
  static TypeId tid = TypeId ("ns3::Ff1TimestampTag")
    .SetParent<Tag> ()
    .SetGroupName ("Applications")
    .AddConstructor<Ff1TimestampTag> ();
  return tid;
}

TypeId
Ff1TimestampTag::GetInstanceTypeId (void) const
{
  return GetTypeId ();
}

uint32_t
Ff1TimestampTag::GetSerializedSize (void) const
{
  // sendTimeNs: int64(8) + cryptoNs: uint64(8) = 16 bytes
  return 16;
}

void
Ff1TimestampTag::Serialize (TagBuffer i) const
{
  i.WriteU64 ((uint64_t)m_sendTimeNs);
  i.WriteU64 (m_cryptoNs);
}

void
Ff1TimestampTag::Deserialize (TagBuffer i)
{
  m_sendTimeNs = (int64_t)i.ReadU64 ();
  m_cryptoNs   = i.ReadU64 ();
}

void
Ff1TimestampTag::Print (std::ostream &os) const
{
  os << "sendTimeNs=" << m_sendTimeNs << ", cryptoNs=" << m_cryptoNs;
}

void
Ff1TimestampTag::SetSendTime (Time t)
{
  m_sendTimeNs = t.GetNanoSeconds ();
}

Time
Ff1TimestampTag::GetSendTime () const
{
  return NanoSeconds (m_sendTimeNs);
}

void
Ff1TimestampTag::SetCryptoNs (uint64_t ns)
{
  m_cryptoNs = ns;
}

uint64_t
Ff1TimestampTag::GetCryptoNs () const
{
  return m_cryptoNs;
}

} // namespace ns3
