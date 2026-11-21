module main

import os
import time

#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>

const af_inet = C.AF_INET
const af_inet6 = C.AF_INET6
const sock_stream = C.SOCK_STREAM
const sock_dgram = C.SOCK_DGRAM
const sol_socket = C.SOL_SOCKET
const so_reuseaddr = C.SO_REUSEADDR
const so_bindtodevice = C.SO_BINDTODEVICE
const so_error = C.SO_ERROR
const ipproto_tcp = C.IPPROTO_TCP
const tcp_nodelay = C.TCP_NODELAY
const ipproto_ipv6 = C.IPPROTO_IPV6
const ipv6_v6only = C.IPV6_V6ONLY
const msg_nosignal = C.MSG_NOSIGNAL
const shut_wr = C.SHUT_WR
const f_getfl = C.F_GETFL
const f_setfl = C.F_SETFL
const o_nonblock = C.O_NONBLOCK
const poll_in = C.POLLIN
const poll_out = C.POLLOUT
const poll_err = C.POLLERR
const poll_hup = C.POLLHUP
const poll_nval = C.POLLNVAL
const err_intr = C.EINTR
const err_inprogress = C.EINPROGRESS
const err_again = C.EAGAIN
const err_wouldblock = C.EWOULDBLOCK
const err_connrefused = C.ECONNREFUSED
const err_netunreach = C.ENETUNREACH
const err_hostunreach = C.EHOSTUNREACH
const err_timedout = C.ETIMEDOUT
const err_perm = C.EPERM
const err_acces = C.EACCES
const err_nodev = C.ENODEV

struct C.in_addr {}

struct C.sockaddr_in {
mut:
	sin_family u16
	sin_port   u16
	sin_addr   C.in_addr
}

struct C.in6_addr {}

struct C.sockaddr_in6 {
mut:
	sin6_family   u16
	sin6_port     u16
	sin6_flowinfo u32
	sin6_addr     C.in6_addr
	sin6_scope_id u32
}

struct C.sockaddr_storage {
mut:
	ss_family u16
}

struct C.pollfd {
mut:
	fd      int
	events  i16
	revents i16
}

fn C.socket(domain int, stype int, proto int) int
fn C.bind(fd int, addr voidptr, addrlen u32) int
fn C.listen(fd int, backlog int) int
fn C.accept(fd int, addr voidptr, addrlen &u32) int
fn C.connect(fd int, addr voidptr, addrlen u32) int
fn C.setsockopt(fd int, level int, optname int, optval voidptr, optlen u32) int
fn C.getsockopt(fd int, level int, optname int, optval voidptr, optlen &u32) int
fn C.getsockname(fd int, addr voidptr, addrlen &u32) int
fn C.getpeername(fd int, addr voidptr, addrlen &u32) int
fn C.recv(fd int, buf voidptr, len uint, flags int) int
fn C.send(fd int, buf voidptr, len uint, flags int) int
fn C.recvfrom(fd int, buf voidptr, len uint, flags int, src voidptr, srclen &u32) int
fn C.sendto(fd int, buf voidptr, len uint, flags int, dst voidptr, dstlen u32) int
fn C.shutdown(fd int, how int) int
fn C.close(fd int) int
fn C.fcntl(fd int, cmd int, arg int) int
fn C.poll(fds &C.pollfd, nfds u32, timeout int) int
fn C.inet_pton(af int, src &char, dst voidptr) int
fn C.inet_ntop(af int, src voidptr, dst &char, size u32) &char
fn C.if_nametoindex(ifname &char) u32

struct IpAddr {
	is_v6 bool
	v4    [4]u8
	v6    [16]u8
}

struct Endpoint {
	ip   IpAddr
	port u16
}

struct PollItem {
mut:
	fd      int
	events  i16
	revents i16
}

fn now_ms() i64 {
	return time.sys_mono_now() / 1_000_000
}

fn err_msg(code int) string {
	return os.posix_get_error_msg(code)
}

fn is_wouldblock(code int) bool {
	return code == err_again || code == err_wouldblock
}

fn (ip IpAddr) canonical() IpAddr {
	if !ip.is_v6 {
		return ip
	}
	for i in 0 .. 10 {
		if ip.v6[i] != 0 {
			return ip
		}
	}
	if ip.v6[10] == 0xff && ip.v6[11] == 0xff {
		mut v4 := [4]u8{}
		for i in 0 .. 4 {
			v4[i] = ip.v6[12 + i]
		}
		return IpAddr{
			is_v6: false
			v4:    v4
		}
	}
	return ip
}

fn (ip IpAddr) is_zero() bool {
	if ip.is_v6 {
		for b in ip.v6 {
			if b != 0 {
				return false
			}
		}
		return true
	}
	for b in ip.v4 {
		if b != 0 {
			return false
		}
	}
	return true
}

fn (a IpAddr) equal(b IpAddr) bool {
	ca := a.canonical()
	cb := b.canonical()
	if ca.is_v6 != cb.is_v6 {
		return false
	}
	if ca.is_v6 {
		for i in 0 .. 16 {
			if ca.v6[i] != cb.v6[i] {
				return false
			}
		}
		return true
	}
	for i in 0 .. 4 {
		if ca.v4[i] != cb.v4[i] {
			return false
		}
	}
	return true
}

fn (ip IpAddr) str() string {
	c := ip.canonical()
	mut buf := [46]u8{}
	res := if c.is_v6 {
		C.inet_ntop(af_inet6, voidptr(&c.v6[0]), &char(&buf[0]), u32(buf.len))
	} else {
		C.inet_ntop(af_inet, voidptr(&c.v4[0]), &char(&buf[0]), u32(buf.len))
	}
	if res == unsafe { nil } {
		return ''
	}
	return unsafe { cstring_to_vstring(res) }
}

fn (ep Endpoint) str() string {
	c := ep.ip.canonical()
	if c.is_v6 {
		return '[${c}]:${ep.port}'
	}
	return '${c}:${ep.port}'
}

fn parse_ip(raw string) !IpAddr {
	mut s := raw.trim_space()
	if s.len >= 2 && s[0] == `[` && s[s.len - 1] == `]` {
		s = s[1..s.len - 1]
	}
	if s.len == 0 {
		return error('empty ip')
	}
	mut v4 := [4]u8{}
	if C.inet_pton(af_inet, &char(s.str), voidptr(&v4[0])) == 1 {
		return IpAddr{
			is_v6: false
			v4:    v4
		}
	}
	mut v6 := [16]u8{}
	if C.inet_pton(af_inet6, &char(s.str), voidptr(&v6[0])) == 1 {
		return IpAddr{
			is_v6: true
			v6:    v6
		}
	}
	return error('invalid ip: ${raw}')
}

fn put_be16(dst voidptr, v u16) {
	b := [u8(v >> 8), u8(v & 0xff)]!
	unsafe {
		vmemcpy(dst, &b[0], 2)
	}
}

fn get_be16(src voidptr) u16 {
	mut b := [2]u8{}
	unsafe {
		vmemcpy(&b[0], src, 2)
	}
	return (u16(b[0]) << 8) | u16(b[1])
}

fn make_sockaddr(ep Endpoint) (C.sockaddr_storage, u32) {
	mut st := C.sockaddr_storage{}
	if ep.ip.is_v6 {
		mut sa := C.sockaddr_in6{}
		sa.sin6_family = u16(af_inet6)
		put_be16(&sa.sin6_port, ep.port)
		unsafe {
			vmemcpy(&sa.sin6_addr, &ep.ip.v6[0], 16)
			vmemcpy(&st, &sa, int(sizeof(C.sockaddr_in6)))
		}
		return st, u32(sizeof(C.sockaddr_in6))
	}
	mut sa := C.sockaddr_in{}
	sa.sin_family = u16(af_inet)
	put_be16(&sa.sin_port, ep.port)
	unsafe {
		vmemcpy(&sa.sin_addr, &ep.ip.v4[0], 4)
		vmemcpy(&st, &sa, int(sizeof(C.sockaddr_in)))
	}
	return st, u32(sizeof(C.sockaddr_in))
}

fn from_sockaddr(st &C.sockaddr_storage) !Endpoint {
	if int(st.ss_family) == af_inet {
		mut sa := C.sockaddr_in{}
		unsafe {
			vmemcpy(&sa, st, int(sizeof(C.sockaddr_in)))
		}
		mut v4 := [4]u8{}
		unsafe {
			vmemcpy(&v4[0], &sa.sin_addr, 4)
		}
		return Endpoint{
			ip:   IpAddr{
				is_v6: false
				v4:    v4
			}
			port: get_be16(&sa.sin_port)
		}
	}
	if int(st.ss_family) == af_inet6 {
		mut sa := C.sockaddr_in6{}
		unsafe {
			vmemcpy(&sa, st, int(sizeof(C.sockaddr_in6)))
		}
		mut v6 := [16]u8{}
		unsafe {
			vmemcpy(&v6[0], &sa.sin6_addr, 16)
		}
		return Endpoint{
			ip:   IpAddr{
				is_v6: true
				v6:    v6
			}
			port: get_be16(&sa.sin6_port)
		}
	}
	return error('unknown address family')
}

fn iface_exists(iface string) bool {
	if iface.len == 0 || iface.len >= 16 {
		return false
	}
	return C.if_nametoindex(&char(iface.str)) != 0
}

fn bind_device(fd int, iface string) ! {
	if iface.len == 0 || iface.len >= 16 {
		return error('invalid interface: ${iface}')
	}
	if C.setsockopt(fd, sol_socket, so_bindtodevice, voidptr(iface.str), u32(iface.len + 1)) < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
}

fn check_bind_device(iface string) ! {
	fd := C.socket(af_inet, sock_dgram, 0)
	if fd < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	defer {
		C.close(fd)
	}
	bind_device(fd, iface)!
}

fn set_nonblock(fd int, on bool) ! {
	mut flags := C.fcntl(fd, f_getfl, 0)
	if flags < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	if on {
		flags |= o_nonblock
	} else {
		flags &= ~o_nonblock
	}
	if C.fcntl(fd, f_setfl, flags) < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
}

fn set_nodelay(fd int) {
	opt := int(1)
	C.setsockopt(fd, ipproto_tcp, tcp_nodelay, voidptr(&opt), u32(sizeof(int)))
}

fn close_fd(fd int) {
	if fd >= 0 {
		C.close(fd)
	}
}

fn shutdown_wr(fd int) {
	if fd >= 0 {
		C.shutdown(fd, shut_wr)
	}
}

fn get_local_endpoint(fd int) !Endpoint {
	mut st := C.sockaddr_storage{}
	mut slen := u32(sizeof(C.sockaddr_storage))
	if C.getsockname(fd, voidptr(&st), &slen) < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	return from_sockaddr(&st)
}

fn get_peer_endpoint(fd int) !Endpoint {
	mut st := C.sockaddr_storage{}
	mut slen := u32(sizeof(C.sockaddr_storage))
	if C.getpeername(fd, voidptr(&st), &slen) < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	return from_sockaddr(&st)
}

fn open_listener(ep Endpoint) !int {
	family := if ep.ip.is_v6 { af_inet6 } else { af_inet }
	fd := C.socket(family, sock_stream, 0)
	if fd < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	one := int(1)
	C.setsockopt(fd, sol_socket, so_reuseaddr, voidptr(&one), u32(sizeof(int)))
	if ep.ip.is_v6 && ep.ip.is_zero() {
		zero := int(0)
		C.setsockopt(fd, ipproto_ipv6, ipv6_v6only, voidptr(&zero), u32(sizeof(int)))
	}
	st, slen := make_sockaddr(ep)
	if C.bind(fd, voidptr(&st), slen) < 0 {
		code := C.errno
		C.close(fd)
		return error_with_code(err_msg(code), code)
	}
	if C.listen(fd, 128) < 0 {
		code := C.errno
		C.close(fd)
		return error_with_code(err_msg(code), code)
	}
	return fd
}

fn accept_conn(lfd int) !(int, Endpoint) {
	for {
		mut st := C.sockaddr_storage{}
		mut slen := u32(sizeof(C.sockaddr_storage))
		cfd := C.accept(lfd, voidptr(&st), &slen)
		if cfd < 0 {
			code := C.errno
			if code == err_intr {
				continue
			}
			return error_with_code(err_msg(code), code)
		}
		set_nodelay(cfd)
		peer := from_sockaddr(&st) or { get_peer_endpoint(cfd) or { Endpoint{} } }
		return cfd, peer
	}
	return error('accept aborted')
}

fn wait_poll(fd int, events i16, timeout_ms int) !bool {
	deadline := now_ms() + i64(timeout_ms)
	mut pfd := C.pollfd{
		fd:     fd
		events: events
	}
	for {
		rem := int(deadline - now_ms())
		if rem <= 0 {
			return false
		}
		pfd.revents = 0
		r := C.poll(&pfd, 1, rem)
		if r < 0 {
			code := C.errno
			if code == err_intr {
				continue
			}
			return error_with_code(err_msg(code), code)
		}
		return r > 0
	}
	return false
}

fn poll_items(mut items []PollItem, timeout_ms int) !int {
	mut pfds := [4]C.pollfd{}
	n := items.len
	for i in 0 .. n {
		pfds[i].fd = items[i].fd
		pfds[i].events = items[i].events
		pfds[i].revents = 0
	}
	for {
		r := C.poll(&pfds[0], u32(n), timeout_ms)
		if r < 0 {
			code := C.errno
			if code == err_intr {
				continue
			}
			return error_with_code(err_msg(code), code)
		}
		for i in 0 .. n {
			items[i].revents = pfds[i].revents
		}
		return r
	}
	return 0
}

fn dial_tcp_iface(ep Endpoint, iface string, timeout_ms int) !int {
	family := if ep.ip.is_v6 { af_inet6 } else { af_inet }
	fd := C.socket(family, sock_stream, 0)
	if fd < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	bind_device(fd, iface) or {
		C.close(fd)
		return err
	}
	set_nodelay(fd)
	set_nonblock(fd, true) or {
		C.close(fd)
		return err
	}
	st, slen := make_sockaddr(ep)
	rc := C.connect(fd, voidptr(&st), slen)
	if rc < 0 {
		code := C.errno
		if code != err_inprogress {
			C.close(fd)
			return error_with_code(err_msg(code), code)
		}
		ready := wait_poll(fd, i16(poll_out), timeout_ms) or {
			C.close(fd)
			return err
		}
		if !ready {
			C.close(fd)
			return error_with_code('connect timed out', err_timedout)
		}
		mut so_err := int(0)
		mut optlen := u32(sizeof(int))
		if C.getsockopt(fd, sol_socket, so_error, voidptr(&so_err), &optlen) < 0 {
			ecode := C.errno
			C.close(fd)
			return error_with_code(err_msg(ecode), ecode)
		}
		if so_err != 0 {
			C.close(fd)
			return error_with_code(err_msg(so_err), so_err)
		}
	}
	set_nonblock(fd, false) or {
		C.close(fd)
		return err
	}
	return fd
}

fn open_udp_local(ip IpAddr) !(int, Endpoint) {
	c := ip.canonical()
	family := if c.is_v6 { af_inet6 } else { af_inet }
	fd := C.socket(family, sock_dgram, 0)
	if fd < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	st, slen := make_sockaddr(Endpoint{
		ip:   c
		port: 0
	})
	if C.bind(fd, voidptr(&st), slen) < 0 {
		code := C.errno
		C.close(fd)
		return error_with_code(err_msg(code), code)
	}
	ep := get_local_endpoint(fd) or {
		C.close(fd)
		return err
	}
	return fd, ep
}

fn open_udp_iface(is_v6 bool, iface string) !int {
	family := if is_v6 { af_inet6 } else { af_inet }
	fd := C.socket(family, sock_dgram, 0)
	if fd < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	if is_v6 {
		one := int(1)
		C.setsockopt(fd, ipproto_ipv6, ipv6_v6only, voidptr(&one), u32(sizeof(int)))
	}
	bind_device(fd, iface) or {
		C.close(fd)
		return err
	}
	return fd
}

fn open_udp_connected_iface(ep Endpoint, iface string) !int {
	fd := open_udp_iface(ep.ip.is_v6, iface)!
	st, slen := make_sockaddr(ep)
	if C.connect(fd, voidptr(&st), slen) < 0 {
		code := C.errno
		C.close(fd)
		return error_with_code(err_msg(code), code)
	}
	return fd
}

fn read_exact(fd int, mut dst []u8, timeout_ms int) ! {
	if dst.len == 0 {
		return
	}
	deadline := now_ms() + i64(timeout_ms)
	mut off := 0
	for off < dst.len {
		rem := int(deadline - now_ms())
		if rem <= 0 {
			return error_with_code('read timed out', err_timedout)
		}
		ready := wait_poll(fd, i16(poll_in), rem)!
		if !ready {
			return error_with_code('read timed out', err_timedout)
		}
		n := C.recv(fd, unsafe { voidptr(&dst[off]) }, uint(dst.len - off), 0)
		if n > 0 {
			off += n
			continue
		}
		if n == 0 {
			return error('unexpected eof')
		}
		code := C.errno
		if code == err_intr || is_wouldblock(code) {
			continue
		}
		return error_with_code(err_msg(code), code)
	}
}

fn write_all(fd int, data []u8, timeout_ms int) ! {
	if data.len == 0 {
		return
	}
	deadline := now_ms() + i64(timeout_ms)
	mut off := 0
	for off < data.len {
		rem := int(deadline - now_ms())
		if rem <= 0 {
			return error_with_code('write timed out', err_timedout)
		}
		ready := wait_poll(fd, i16(poll_out), rem)!
		if !ready {
			return error_with_code('write timed out', err_timedout)
		}
		n := C.send(fd, unsafe { voidptr(&data[off]) }, uint(data.len - off), msg_nosignal)
		if n > 0 {
			off += n
			continue
		}
		if n < 0 {
			code := C.errno
			if code == err_intr || is_wouldblock(code) {
				continue
			}
			return error_with_code(err_msg(code), code)
		}
		return error('short write')
	}
}

fn raw_recv(fd int, mut buf []u8) (int, int) {
	if buf.len == 0 {
		return 0, 0
	}
	n := C.recv(fd, voidptr(buf.data), uint(buf.len), 0)
	if n < 0 {
		return -1, C.errno
	}
	return n, 0
}

fn raw_send(fd int, data []u8) (int, int) {
	if data.len == 0 {
		return 0, 0
	}
	n := C.send(fd, voidptr(data.data), uint(data.len), msg_nosignal)
	if n < 0 {
		return -1, C.errno
	}
	return n, 0
}

fn raw_send_slice(fd int, data []u8, off int, len int) (int, int) {
	if len <= 0 {
		return 0, 0
	}
	n := C.send(fd, unsafe { voidptr(&data[off]) }, uint(len), msg_nosignal)
	if n < 0 {
		return -1, C.errno
	}
	return n, 0
}

fn udp_send_to(fd int, data []u8, ep Endpoint) !int {
	st, slen := make_sockaddr(ep)
	ptr := if data.len > 0 { voidptr(data.data) } else { unsafe { nil } }
	n := C.sendto(fd, ptr, uint(data.len), msg_nosignal, voidptr(&st), slen)
	if n < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	return n
}

fn udp_recv_from(fd int, mut buf []u8) !(int, Endpoint) {
	return udp_recv_from_slice(fd, mut buf, 0)
}

fn udp_recv_from_slice(fd int, mut buf []u8, off int) !(int, Endpoint) {
	mut st := C.sockaddr_storage{}
	mut slen := u32(sizeof(C.sockaddr_storage))
	n := C.recvfrom(fd, unsafe { voidptr(&buf[off]) }, uint(buf.len - off), 0, voidptr(&st),
		&slen)
	if n < 0 {
		code := C.errno
		return error_with_code(err_msg(code), code)
	}
	ep := from_sockaddr(&st)!
	return n, ep
}