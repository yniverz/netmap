//go:build linux

package checks

import (
	"context"
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func init() { unprivTrace, unprivTrace6 = traceErrQueue, traceErrQueue6 }

// traceErrQueue traces with an unprivileged ICMP datagram socket: Linux doesn't hand "time
// exceeded" messages to such a socket as normal packets, but with IP_RECVERR it queues them on
// the socket's error queue together with the router's address (like tracepath). No root, no
// CAP_NET_RAW.
func traceErrQueue(ctx context.Context, dst net.IP, maxHops, base int) (map[int]Hop, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1); err != nil {
		return nil, err
	}
	var to unix.SockaddrInet4
	copy(to.Addr[:], dst.To4())
	sent := make(map[int]time.Time, maxHops)
	got := map[int]Hop{}
	buf := make([]byte, 1500)
	oob := make([]byte, 512)
	seqTTL := func(b []byte) int {
		if len(b) < 8 {
			return -1
		}
		return (int(binary.BigEndian.Uint16(b[6:8])) - base) & 0xffff
	}
	drain := func() {
		for {
			// errors first: routers on the way ("time exceeded") and the final "unreachable"
			n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE)
			if err != nil {
				break
			}
			ttl := seqTTL(buf[:n])
			msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
			for _, m := range msgs {
				if m.Header.Level != unix.IPPROTO_IP || m.Header.Type != unix.IP_RECVERR || len(m.Data) < 16+8 {
					continue
				}
				// struct sock_extended_err (16 bytes) followed by the offender's sockaddr_in
				origin := m.Data[4]
				if origin != unix.SO_EE_ORIGIN_ICMP {
					continue
				}
				off := m.Data[16:]
				if binary.LittleEndian.Uint16(off[0:2]) != unix.AF_INET {
					continue
				}
				ip := net.IPv4(off[4], off[5], off[6], off[7]).String()
				if ttl >= 1 && ttl <= maxHops {
					if _, dup := got[ttl]; !dup {
						// struct sock_extended_err: errno u32, origin u8, type u8 (3 = destination unreachable), code u8
						got[ttl] = Hop{TTL: ttl, IP: ip, RTT: float64(time.Since(sent[ttl]).Microseconds()) / 1000, Unreachable: m.Data[5] == 3}
					}
				}
			}
		}
		for {
			// the destination's echo replies
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				break
			}
			if n >= 8 && buf[0] == 0 { // echo reply
				ttl := seqTTL(buf[:n])
				if ttl >= 1 && ttl <= maxHops {
					if _, dup := got[ttl]; !dup {
						got[ttl] = Hop{TTL: ttl, IP: dst.String(), RTT: float64(time.Since(sent[ttl]).Microseconds()) / 1000}
					}
				}
			}
		}
	}
	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl); err != nil {
			return got, err
		}
		pkt := make([]byte, 8+12)
		pkt[0] = 8 // echo request; the kernel fills in the identifier and the checksum
		binary.BigEndian.PutUint16(pkt[6:8], uint16(base+ttl))
		copy(pkt[8:], "netmap-trace")
		sent[ttl] = time.Now()
		_ = unix.Sendto(fd, pkt, 0, &to)
		// wait ~20 ms before the next TTL, but read answers the moment they arrive (accurate RTTs)
		until := time.Now().Add(20 * time.Millisecond)
		for left := time.Until(until); left > 0; left = time.Until(until) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLERR}}
			if n, _ := unix.Poll(fds, max(1, int(left.Milliseconds()))); n > 0 {
				drain()
			}
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLERR}}
		if n, _ := unix.Poll(fds, 100); n > 0 {
			drain()
		}
	}
	return got, nil
}

// traceErrQueue6 is traceErrQueue for IPv6: an unprivileged ICMPv6 datagram socket with IPV6_RECVERR; the
// hop limit rises per probe and routers' "time exceeded" (type 3) or "unreachable" (type 1) answers land on
// the error queue together with the router's address.
func traceErrQueue6(ctx context.Context, dst net.IP, maxHops, base int) (map[int]Hop, error) {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMPV6)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1); err != nil {
		return nil, err
	}
	var to unix.SockaddrInet6
	copy(to.Addr[:], dst.To16())
	sent := make(map[int]time.Time, maxHops)
	got := map[int]Hop{}
	buf := make([]byte, 1500)
	oob := make([]byte, 512)
	seqTTL := func(b []byte) int {
		if len(b) < 8 {
			return -1
		}
		return (int(binary.BigEndian.Uint16(b[6:8])) - base) & 0xffff
	}
	drain := func() {
		for {
			n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE)
			if err != nil {
				break
			}
			ttl := seqTTL(buf[:n])
			msgs, _ := unix.ParseSocketControlMessage(oob[:oobn])
			for _, m := range msgs {
				// struct sock_extended_err (16 bytes) followed by the offender's sockaddr_in6 (28 bytes)
				if m.Header.Level != unix.IPPROTO_IPV6 || m.Header.Type != unix.IPV6_RECVERR || len(m.Data) < 16+24 {
					continue
				}
				if m.Data[4] != unix.SO_EE_ORIGIN_ICMP6 {
					continue
				}
				off := m.Data[16:]
				if binary.LittleEndian.Uint16(off[0:2]) != unix.AF_INET6 {
					continue
				}
				ip := net.IP(append([]byte(nil), off[8:24]...)).String()
				if ttl >= 1 && ttl <= maxHops {
					if _, dup := got[ttl]; !dup {
						got[ttl] = Hop{TTL: ttl, IP: ip, RTT: float64(time.Since(sent[ttl]).Microseconds()) / 1000, Unreachable: m.Data[5] == 1}
					}
				}
			}
		}
		for {
			n, _, err := unix.Recvfrom(fd, buf, 0)
			if err != nil {
				break
			}
			if n >= 8 && buf[0] == 129 { // echo reply
				ttl := seqTTL(buf[:n])
				if ttl >= 1 && ttl <= maxHops {
					if _, dup := got[ttl]; !dup {
						got[ttl] = Hop{TTL: ttl, IP: dst.String(), RTT: float64(time.Since(sent[ttl]).Microseconds()) / 1000}
					}
				}
			}
		}
	}
	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl); err != nil {
			return got, err
		}
		pkt := make([]byte, 8+12)
		pkt[0] = 128 // echo request; the kernel fills in the identifier and the checksum
		binary.BigEndian.PutUint16(pkt[6:8], uint16(base+ttl))
		copy(pkt[8:], "netmap-trace")
		sent[ttl] = time.Now()
		_ = unix.Sendto(fd, pkt, 0, &to)
		until := time.Now().Add(20 * time.Millisecond)
		for left := time.Until(until); left > 0; left = time.Until(until) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLERR}}
			if n, _ := unix.Poll(fds, max(1, int(left.Milliseconds()))); n > 0 {
				drain()
			}
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN | unix.POLLERR}}
		if n, _ := unix.Poll(fds, 100); n > 0 {
			drain()
		}
	}
	return got, nil
}
