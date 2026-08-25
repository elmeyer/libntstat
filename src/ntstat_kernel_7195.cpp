
#include "NTStatKernelStructHandler.hpp"

// definitions from darwin-xnu/bsd/net/ntstat.h kernel header

#include <uuid/uuid.h>

#include "ntstat_kernel_7195.h"

#include <stddef.h>
#include <string.h>
#include <vector>
#include <string>
using namespace std;

// The descriptor field offsets read below, as clang lays them out for Darwin.
// Unchanged from xnu-7195 through xnu-12377; later revisions append to the
// descriptor tails, which does not move any field read here.

static_assert(offsetof(nstat_tcp_descriptor, ifindex)  ==  72, "tcp ifindex");
static_assert(offsetof(nstat_tcp_descriptor, state)    ==  76, "tcp state");
static_assert(offsetof(nstat_tcp_descriptor, txwindow) == 100, "tcp txwindow");
static_assert(offsetof(nstat_tcp_descriptor, txcwindow)== 104, "tcp txcwindow");
static_assert(offsetof(nstat_tcp_descriptor, pid)      == 116, "tcp pid");
static_assert(offsetof(nstat_tcp_descriptor, local)    == 124, "tcp local");
static_assert(offsetof(nstat_tcp_descriptor, remote)   == 152, "tcp remote");
static_assert(offsetof(nstat_tcp_descriptor, pname)    == 196, "tcp pname");
static_assert(sizeof(nstat_tcp_descriptor)             == 336, "tcp descriptor");

static_assert(offsetof(nstat_udp_descriptor, local)    ==  56, "udp local");
static_assert(offsetof(nstat_udp_descriptor, remote)   ==  84, "udp remote");
static_assert(offsetof(nstat_udp_descriptor, ifindex)  == 112, "udp ifindex");
static_assert(offsetof(nstat_udp_descriptor, pid)      == 128, "udp pid");
static_assert(offsetof(nstat_udp_descriptor, pname)    == 132, "udp pname");
static_assert(sizeof(nstat_udp_descriptor)             == 272, "udp descriptor");

static_assert(sizeof(nstat_counts)                     == 112, "counts");
static_assert(sizeof(nstat_msg_src_description)        ==  40, "src desc message");

class NTStatKernel7195 : public NTStatKernelStructHandler
{
public:

  virtual bool isProviderTcp(uint64_t providerId){
    return (NSTAT_PROVIDER_TCP_KERNEL == providerId)||(NSTAT_PROVIDER_TCP_USERLAND == providerId);}

  virtual bool isProviderUdp(uint64_t providerId) {
    return (NSTAT_PROVIDER_UDP_KERNEL == providerId)||(NSTAT_PROVIDER_UDP_USERLAND == providerId);}

  virtual bool isProviderInterface(uint64_t providerId) { return NSTAT_PROVIDER_IFNET == providerId; }

  //--------------------------------------------------------------------
  // write GET_SRC_DESC message to dest
  //--------------------------------------------------------------------
  virtual void writeSrcDesc(MsgDest &dest, uint64_t providerId, uint64_t srcRef )
  {
    nstat_msg_get_src_description msg = nstat_msg_get_src_description();

    NTSTAT_MSG_HDR(msg, dest, NSTAT_MSG_TYPE_GET_SRC_DESC);

    msg.srcref = srcRef;

    dest.send(&msg.hdr, sizeof(msg));
  }

  //--------------------------------------------------------------------
  // write QUERY_SRC message to dest
  //--------------------------------------------------------------------
  virtual void writeQuerySrc(MsgDest &dest, uint64_t srcRef)
  {
    nstat_msg_query_src_req msg = nstat_msg_query_src_req();

    NTSTAT_MSG_HDR(msg, dest, NSTAT_MSG_TYPE_QUERY_SRC);

    msg.srcref= srcRef;

    dest.send(&msg.hdr, sizeof(msg));
  }

  //--------------------------------------------------------------------
  // write ADD_ADD_SRCS message to dest
  //--------------------------------------------------------------------
  virtual void writeAddAllSrc(MsgDest &dest, uint32_t providerId)
  {
    nstat_msg_add_all_srcs msg = nstat_msg_add_all_srcs();

    NTSTAT_MSG_HDR(msg, dest, NSTAT_MSG_TYPE_ADD_ALL_SRCS);

    msg.provider = providerId ;

    dest.send(&msg.hdr, sizeof(msg));
  }

  // xnu-3789 is first time we see split _KERNEL and _USERLAND

  virtual void writeAddAllTcpSrc(MsgDest &dest) {
      writeAddAllSrc(dest, NSTAT_PROVIDER_TCP_KERNEL);
    //writeAddAllSrc(dest, NSTAT_PROVIDER_TCP_USERLAND);
  }

  virtual void writeAddAllUdpSrc(MsgDest &dest) {
      writeAddAllSrc(dest, NSTAT_PROVIDER_UDP_KERNEL);
    //writeAddAllSrc(dest, NSTAT_PROVIDER_UDP_USERLAND);
  }

  virtual void writeAddAllInterfaces(MsgDest &dest) {
    writeAddAllSrc(dest, NSTAT_PROVIDER_IFNET);
  }
  

  //--------------------------------------------------------------------
  // extract srcRef, providerId (if possible) from message
  //--------------------------------------------------------------------
  virtual void getSrcRef(nstat_msg_hdr* msg, int structlen, uint64_t &srcRef, uint32_t &providerId) {
    switch(msg->type)
    {
      case NSTAT_MSG_TYPE_SRC_COUNTS:
        srcRef = ((nstat_msg_src_counts*)msg)->srcref;
        break;
      case NSTAT_MSG_TYPE_SRC_DESC:
        srcRef = ((nstat_msg_src_description*)msg)->srcref;
        providerId = ((nstat_msg_src_description*)msg)->provider;
        break;
      case NSTAT_MSG_TYPE_GET_SRC_DESC:
        srcRef = ((nstat_msg_get_src_description*)msg)->srcref;
        break;
      case NSTAT_MSG_TYPE_QUERY_SRC:
        srcRef = ((nstat_msg_query_src_req*)msg)->srcref;
        break;
      case NSTAT_MSG_TYPE_SRC_ADDED:
        srcRef = ((nstat_msg_src_added*)msg)->srcref;
        providerId = ((nstat_msg_src_added*)msg)->provider;
        break;
      case NSTAT_MSG_TYPE_SRC_REMOVED:
        srcRef = ((nstat_msg_src_removed*)msg)->srcref;
        break;
      default:
        //printf("E getSrcRef not implemented for type %d\n", msg->type);
        break;
    }
  }


  //--------------------------------------------------------------------
  // A descriptor can be longer than the struct defined here, since later
  // kernel revisions append fields to it.  Shorter than the fields read
  // means it is not the struct we take it for.
  //--------------------------------------------------------------------
  bool haveDescFields(int structlen, size_t bytesRead)
  {
    return structlen >= (int)(offsetof(nstat_msg_src_description, data) + bytesRead);
  }

  //--------------------------------------------------------------------
  // the kernel sets length and family on every address it reports
  //--------------------------------------------------------------------
  bool isAddrValid(const struct sockaddr* addr)
  {
    if (AF_INET == addr->sa_family)  return addr->sa_len == sizeof(struct sockaddr_in);
    if (AF_INET6 == addr->sa_family) return addr->sa_len == sizeof(struct sockaddr_in6);
    return false;
  }

  //--------------------------------------------------------------------
  // populate dest with message data
  //--------------------------------------------------------------------
  virtual bool readSrcDesc(nstat_msg_hdr*hdr, int structlen, NTStatStream* dest )
  {
    nstat_msg_src_description *msg = (nstat_msg_src_description*)hdr;
    if (isProviderTcp(msg->provider)) {
      nstat_tcp_descriptor*tcp = (nstat_tcp_descriptor*)msg->data;
      if (!haveDescFields(structlen, offsetof(nstat_tcp_descriptor, pname) + sizeof(tcp->pname))) return false;
      if (!isAddrValid((const struct sockaddr*)&tcp->local)) return false;
      readTcpSrcDesc(hdr, structlen, dest);
    } else if (isProviderUdp(msg->provider)) {
      nstat_udp_descriptor*udp = (nstat_udp_descriptor*)msg->data;
      if (!haveDescFields(structlen, offsetof(nstat_udp_descriptor, pname) + sizeof(udp->pname))) return false;
      if (!isAddrValid((const struct sockaddr*)&udp->local)) return false;
      readUdpSrcDesc(hdr, structlen, dest);
    } else {
      return false;
    }
    return true;
  }

  
  //--------------------------------------------------------------------
  // populate dest with message ifnet data
  //--------------------------------------------------------------------
  /*
  virtual bool readSrcDesc(nstat_msg_hdr* hdr, int structlen, NTStatInterface* dest )
  {
    nstat_msg_src_description *msg = (nstat_msg_src_description*)hdr;
    if (msg->provider != NSTAT_PROVIDER_IFNET) return false;
    
    nstat_ifnet_descriptor* ifnet = (nstat_ifnet_descriptor*)msg->data;
    dest->name = string(ifnet->name);
    dest->description = string(ifnet->description);
    dest->ifindex = ifnet->ifindex;
    dest->type = ifnet->type;
    
    return false;
  }*/

  //--------------------------------------------------------------------
  // TCP: populate dest with message data
  //--------------------------------------------------------------------
  virtual void readTcpSrcDesc(nstat_msg_hdr*hdr, int structlen, NTStatStream* dest )
  {
    nstat_msg_src_description *msg = (nstat_msg_src_description*)hdr;
    nstat_tcp_descriptor*tcp = (nstat_tcp_descriptor*)msg->data;

    dest->key.ifindex = tcp->ifindex;
    dest->key.ipproto = IPPROTO_TCP;
    dest->key.isV6 = (tcp->local.v4.sin_family == AF_INET6);

    if (tcp->local.v4.sin_family == AF_INET6)
    {
      dest->key.lport = tcp->local.v6.sin6_port;
      dest->key.local.addr6 = tcp->local.v6.sin6_addr;
      dest->key.rport = tcp->remote.v6.sin6_port;
      dest->key.remote.addr6 = tcp->remote.v6.sin6_addr;
    } else {
      dest->key.lport = tcp->local.v4.sin_port;
      dest->key.rport = tcp->remote.v4.sin_port;
      dest->key.local.addr4 = tcp->local.v4.sin_addr;
      dest->key.remote.addr4 = tcp->remote.v4.sin_addr;
    }
    dest->states.txwindow = tcp->txwindow;
    dest->states.txcwindow = tcp->txcwindow;
    dest->states.state = tcp->state;

    dest->process.pid = tcp->pid;

    strcpy(dest->process.name, ((tcp->pid > 0 && tcp->pname[0]) ? tcp->pname : ""));
  }

  //--------------------------------------------------------------------
  // UDP: populate dest with message data
  //--------------------------------------------------------------------
  virtual void readUdpSrcDesc(nstat_msg_hdr*hdr, int structlen, NTStatStream* dest )
  {
    nstat_msg_src_description *msg = (nstat_msg_src_description*)hdr;
    nstat_udp_descriptor*udp = (nstat_udp_descriptor*)msg->data;

    dest->key.ifindex = udp->ifindex;
    dest->key.ipproto = IPPROTO_UDP;
    dest->key.isV6 = (udp->local.v4.sin_family == AF_INET6);

    if (udp->local.v4.sin_family == AF_INET6)
    {
      dest->key.lport = udp->local.v6.sin6_port;
      dest->key.local.addr6 = udp->local.v6.sin6_addr;
      dest->key.rport = udp->remote.v6.sin6_port;
      dest->key.remote.addr6 = udp->remote.v6.sin6_addr;
    } else {
      dest->key.lport = udp->local.v4.sin_port;
      dest->key.rport = udp->remote.v4.sin_port;
      dest->key.local.addr4 = udp->local.v4.sin_addr;
      dest->key.remote.addr4 = udp->remote.v4.sin_addr;
    }

    dest->process.pid = udp->pid;
    strcpy(dest->process.name, ((udp->pid > 0 && udp->pname[0]) ? udp->pname : ""));
  }

  //--------------------------------------------------------------------
  // populate dest with message counts data
  //--------------------------------------------------------------------
  virtual void readCounts(nstat_msg_hdr*hdr, int structlen, NTStatCounters& dest )
  {
    nstat_msg_src_counts *msg = (nstat_msg_src_counts*)hdr;
    dest.rxbytes = msg->counts.nstat_rxbytes;
    dest.txbytes = msg->counts.nstat_txbytes;
    dest.rxpackets = msg->counts.nstat_rxpackets;
    dest.txpackets = msg->counts.nstat_txpackets;

    dest.cell_rxbytes = msg->counts.nstat_cell_rxbytes;
    dest.cell_txbytes = msg->counts.nstat_cell_txbytes;

    dest.wifi_rxbytes = msg->counts.nstat_wifi_rxbytes;
    dest.wifi_txbytes = msg->counts.nstat_wifi_txbytes;

    dest.wired_rxbytes = msg->counts.nstat_wired_rxbytes;
    dest.wired_txbytes = msg->counts.nstat_wired_txbytes;
  }

};


NTStatKernelStructHandler* NewNTStatKernel7195() {
  return new NTStatKernel7195();
}
