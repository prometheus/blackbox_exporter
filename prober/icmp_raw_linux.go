// Copyright The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prober

import (
	"errors"
	"net"
	"strconv"
	"syscall"
)

// connectRaw connects the socket of c to dst. Packets are still sent with an
// explicit destination, which Linux allows on a connected raw socket.
func connectRaw(c net.PacketConn, dst *net.IPAddr) error {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return errors.New("no access to the socket")
	}
	sa, err := rawSockaddr(dst)
	if err != nil {
		return err
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var cerr error
	if err := rc.Control(func(fd uintptr) { cerr = syscall.Connect(int(fd), sa) }); err != nil {
		return err
	}
	return cerr
}

func rawSockaddr(dst *net.IPAddr) (syscall.Sockaddr, error) {
	if dst == nil {
		return nil, errors.New("no address")
	}
	if ip4 := dst.IP.To4(); ip4 != nil {
		return &syscall.SockaddrInet4{Addr: [4]byte(ip4)}, nil
	}
	ip6 := dst.IP.To16()
	if ip6 == nil {
		return nil, errors.New("not an IP address: " + dst.IP.String())
	}
	sa := &syscall.SockaddrInet6{Addr: [16]byte(ip6)}
	if dst.Zone != "" {
		if ifi, err := net.InterfaceByName(dst.Zone); err == nil {
			sa.ZoneId = uint32(ifi.Index)
		} else if n, nerr := strconv.ParseUint(dst.Zone, 10, 32); nerr == nil {
			sa.ZoneId = uint32(n)
		} else {
			return nil, err
		}
	}
	return sa, nil
}
