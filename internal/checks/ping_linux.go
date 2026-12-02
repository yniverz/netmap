//go:build linux

package checks

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func init() { kernelPing = pingTimestamped }

// pingTimestamped pings over an unprivileged ICMP datagram socket and takes each reply's arrival
// time from the kernel (SO_TIMESTAMPNS). The generic pinger stamps a reply only when its goroutine
// gets to read it; with a hundred checks running that adds up to milliseconds of fake latency to
// single echoes. Here the scheduling delay stays out of the measurement, like fping's.
func pingTimestamped(ctx context.Context, dst net.IP, n int) ([]time.Duration, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
	if err != nil {
		return nil, errNoKernelPing
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1); err != nil {
		return nil, errNoKernelPing
	}
	var to unix.SockaddrInet4
	copy(to.Addr[:], dst.To4())
	base := rand.IntN(0x8000)
	sent := make(map[int]time.Time, n)
	var rtts []time.Duration
	var lastErr error
	buf := make([]byte, 1500)
	oob := make([]byte, 128)
	drain := func() {
		for {
			nr, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
			if err != nil {
				return
			}
			if f, ok := from.(*unix.SockaddrInet4); !ok || !net.IP(f.Addr[:]).Equal(dst) {
				continue
			}
			if nr < 8 || buf[0] != 0 { // echo reply only
				continue
			}
			seq := int(binary.BigEndian.Uint16(buf[6:8]))
			t0, ok := sent[seq]
			if !ok {
				continue
			}
			delete(sent, seq)
			rx := time.Now()
			if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
				for _, m := range msgs {
					if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_TIMESTAMPNS && len(m.Data) >= 16 {
						sec := int64(binary.NativeEndian.Uint64(m.Data[0:8]))
						nsec := int64(binary.NativeEndian.Uint64(m.Data[8:16]))
						rx = time.Unix(sec, nsec)
					}
				}
			}
			// t0 is wall-clock only (Round(0)), so this compares the two realtime stamps
			if d := rx.Sub(t0); d > 0 {
				rtts = append(rtts, d)
			}
		}
	}
	// wait reads replies as they come until the deadline; early = stop once every echo is answered
	wait := func(until time.Time, early bool) {
		for left := time.Until(until); left > 0 && ctx.Err() == nil; left = time.Until(until) {
			if early && len(sent) == 0 {
				return
			}
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if k, _ := unix.Poll(fds, max(1, int(left.Milliseconds()))); k > 0 {
				drain()
			}
		}
	}
	for i := 0; i < n && ctx.Err() == nil; i++ {
		seq := (base + i) & 0xffff
		pkt := make([]byte, 8+28)
		pkt[0] = 8 // echo request; the kernel sets identifier and checksum
		binary.BigEndian.PutUint16(pkt[6:8], uint16(seq))
		copy(pkt[8:], "netmap-ping-0123456789abcdef")
		sent[seq] = time.Now().Round(0)
		if err := unix.Sendto(fd, pkt, 0, &to); err != nil {
			delete(sent, seq)
			lastErr = err
		}
		if i < n-1 {
			wait(time.Now().Add(200*time.Millisecond), false)
		}
	}
	wait(time.Now().Add(time.Second), true)
	return finishPing(rtts, lastErr)
}
