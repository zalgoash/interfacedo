module main

import time

const socks_ver = u8(0x05)
const auth_none = u8(0x00)
const auth_pass = u8(0x02)
const auth_reject = u8(0xff)
const auth_subver = u8(0x01)
const cmd_connect = u8(0x01)
const cmd_udp = u8(0x03)
const atyp_v4 = u8(0x01)
const atyp_domain = u8(0x03)
const atyp_v6 = u8(0x04)
const rep_ok = u8(0x00)
const rep_fail = u8(0x01)
const rep_net_unreach = u8(0x03)
const rep_host_unreach = u8(0x04)
const rep_refused = u8(0x05)
const rep_ttl = u8(0x06)
const rep_bad_cmd = u8(0x07)
const rep_bad_atyp = u8(0x08)
const relay_buf_size = 32768
const idle_timeout_ms = 300_000
const udp_buf_size = 65535

struct Target {
	atyp u8
	ip   IpAddr
	host string
	port u16
}

fn serve_listener(lfd int, b Binding, mut res Resolver, timeout_ms int, verbose bool) {
	defer {
		close_fd(lfd)
	}
	for {
		cfd, peer := accept_conn(lfd) or {
			if verbose {
				eprintln('[${b.iface}] accept error: ${err}')
			}
			time.sleep(50 * time.millisecond)
			continue
		}
		spawn handle_client(cfd, peer, b, mut res, timeout_ms, verbose)
	}
}

fn handle_client(cfd int, peer Endpoint, b Binding, mut res Resolver, timeout_ms int, verbose bool) {
	defer {
		close_fd(cfd)
	}
	negotiate(cfd, b.auth, timeout_ms) or {
		if verbose {
			eprintln('[${b.iface}] ${peer} handshake: ${err}')
		}
		return
	}
	cmd, target := read_request(cfd, timeout_ms) or {
		if err.code() == int(rep_bad_atyp) {
			send_reply(cfd, rep_bad_atyp, zero_ep(), timeout_ms) or {}
		}
		if verbose {
			eprintln('[${b.iface}] ${peer} request: ${err}')
		}
		return
	}
	if cmd == cmd_connect {
		handle_connect(cfd, peer, target, b, mut res, timeout_ms, verbose)
	} else if cmd == cmd_udp {
		handle_udp(cfd, peer, b, mut res, timeout_ms, verbose)
	} else {
		send_reply(cfd, rep_bad_cmd, zero_ep(), timeout_ms) or {}
	}
}

fn negotiate(cfd int, auth Auth, timeout_ms int) ! {
	mut hdr := []u8{len: 2}
	read_exact(cfd, mut hdr, timeout_ms)!
	if hdr[0] != socks_ver || hdr[1] == 0 {
		return error('unsupported socks version')
	}
	mut methods := []u8{len: int(hdr[1])}
	read_exact(cfd, mut methods, timeout_ms)!
	want := if auth.enabled { auth_pass } else { auth_none }
	if want !in methods {
		write_all(cfd, [socks_ver, auth_reject], timeout_ms) or {}
		return error('no compatible auth method')
	}
	write_all(cfd, [socks_ver, want], timeout_ms)!
	if auth.enabled {
		check_auth(cfd, auth, timeout_ms)!
	}
}

fn check_auth(cfd int, auth Auth, timeout_ms int) ! {
	mut hdr := []u8{len: 2}
	read_exact(cfd, mut hdr, timeout_ms)!
	if hdr[0] != auth_subver || hdr[1] == 0 {
		write_all(cfd, [auth_subver, u8(0x01)], timeout_ms) or {}
		return error('invalid auth packet')
	}
	mut ubuf := []u8{len: int(hdr[1])}
	read_exact(cfd, mut ubuf, timeout_ms)!
	mut plen := []u8{len: 1}
	read_exact(cfd, mut plen, timeout_ms)!
	if plen[0] == 0 {
		write_all(cfd, [auth_subver, u8(0x01)], timeout_ms) or {}
		return error('empty password')
	}
	mut pbuf := []u8{len: int(plen[0])}
	read_exact(cfd, mut pbuf, timeout_ms)!
	if ct_equal(ubuf, auth.user.bytes()) && ct_equal(pbuf, auth.pass.bytes()) {
		write_all(cfd, [auth_subver, u8(0x00)], timeout_ms)!
		return
	}
	write_all(cfd, [auth_subver, u8(0x01)], timeout_ms) or {}
	return error('invalid credentials')
}

fn read_request(cfd int, timeout_ms int) !(u8, Target) {
	mut hdr := []u8{len: 4}
	read_exact(cfd, mut hdr, timeout_ms)!
	if hdr[0] != socks_ver {
		return error('bad request version')
	}
	cmd := hdr[1]
	atyp := hdr[3]
	mut ip := IpAddr{}
	mut host := ''
	if atyp == atyp_v4 {
		mut raw := []u8{len: 4}
		read_exact(cfd, mut raw, timeout_ms)!
		mut v4 := [4]u8{}
		for i in 0 .. 4 {
			v4[i] = raw[i]
		}
		ip = IpAddr{
			is_v6: false
			v4:    v4
		}
	} else if atyp == atyp_v6 {
		mut raw := []u8{len: 16}
		read_exact(cfd, mut raw, timeout_ms)!
		mut v6 := [16]u8{}
		for i in 0 .. 16 {
			v6[i] = raw[i]
		}
		ip = IpAddr{
			is_v6: true
			v6:    v6
		}
	} else if atyp == atyp_domain {
		mut dlen := []u8{len: 1}
		read_exact(cfd, mut dlen, timeout_ms)!
		if dlen[0] == 0 {
			return error_with_code('empty domain', int(rep_bad_atyp))
		}
		mut dbuf := []u8{len: int(dlen[0])}
		read_exact(cfd, mut dbuf, timeout_ms)!
		host = dbuf.bytestr()
	} else {
		return error_with_code('unsupported atyp', int(rep_bad_atyp))
	}
	mut pbuf := []u8{len: 2}
	read_exact(cfd, mut pbuf, timeout_ms)!
	port := read_be16(pbuf, 0)
	return cmd, Target{
		atyp: atyp
		ip:   ip
		host: host
		port: port
	}
}

fn handle_connect(cfd int, peer Endpoint, target Target, b Binding, mut res Resolver, timeout_ms int, verbose bool) {
	rfd, resolved := dial_target(target, b.iface, mut res, timeout_ms) or {
		rep := errno_to_reply(err.code())
		send_reply(cfd, rep, zero_ep(), timeout_ms) or {}
		if verbose {
			dest := target_label(target)
			eprintln('[${b.iface}] ${peer} -> ${dest} failed: ${err}')
		}
		return
	}
	defer {
		close_fd(rfd)
	}
	bnd := get_local_endpoint(rfd) or { zero_ep() }
	send_reply(cfd, rep_ok, bnd, timeout_ms) or { return }
	if verbose {
		if target.atyp == atyp_domain {
			println('[${b.iface}] ${peer} -> ${target.host}:${target.port} (${resolved})')
		} else {
			println('[${b.iface}] ${peer} -> ${resolved}:${target.port}')
		}
	}
	relay_tcp(cfd, rfd, idle_timeout_ms)
}

fn dial_target(target Target, iface string, mut res Resolver, timeout_ms int) !(int, IpAddr) {
	if target.atyp != atyp_domain {
		fd := dial_tcp_iface(Endpoint{
			ip:   target.ip
			port: target.port
		}, iface, timeout_ms)!
		return fd, target.ip
	}
	if literal := parse_ip(target.host) {
		fd := dial_tcp_iface(Endpoint{
			ip:   literal
			port: target.port
		}, iface, timeout_ms)!
		return fd, literal
	}
	mut last_msg := 'resolve failed'
	mut last_code := err_hostunreach
	v4, nx := res.query_records(iface, target.host, dns_type_a) or {
		last_msg = err.msg()
		[]IpAddr{}, false
	}
	if nx {
		return error_with_code('nxdomain: ${target.host}', err_hostunreach)
	}
	for ip in v4 {
		fd := dial_tcp_iface(Endpoint{
			ip:   ip
			port: target.port
		}, iface, timeout_ms) or {
			last_msg = err.msg()
			last_code = err.code()
			continue
		}
		return fd, ip
	}
	v6, _ := res.query_records(iface, target.host, dns_type_aaaa) or {
		return error_with_code(last_msg, last_code)
	}
	for ip in v6 {
		fd := dial_tcp_iface(Endpoint{
			ip:   ip
			port: target.port
		}, iface, timeout_ms) or {
			last_msg = err.msg()
			last_code = err.code()
			continue
		}
		return fd, ip
	}
	return error_with_code(last_msg, last_code)
}

fn handle_udp(cfd int, peer Endpoint, b Binding, mut res Resolver, timeout_ms int, verbose bool) {
	local_tcp := get_local_endpoint(cfd) or {
		send_reply(cfd, rep_fail, zero_ep(), timeout_ms) or {}
		return
	}
	ufd, udp_bnd := open_udp_local(local_tcp.ip) or {
		send_reply(cfd, rep_fail, zero_ep(), timeout_ms) or {}
		return
	}
	defer {
		close_fd(ufd)
	}
	out4 := open_udp_iface(false, b.iface) or { -1 }
	defer {
		close_fd(out4)
	}
	out6 := open_udp_iface(true, b.iface) or { -1 }
	defer {
		close_fd(out6)
	}
	if out4 < 0 && out6 < 0 {
		send_reply(cfd, rep_fail, zero_ep(), timeout_ms) or {}
		return
	}
	send_reply(cfd, rep_ok, udp_bnd, timeout_ms) or { return }
	if verbose {
		println('[${b.iface}] ${peer} udp -> ${udp_bnd}')
	}
	mut client_udp := Endpoint{}
	mut has_client := false
	peer_ip := peer.ip.canonical()
	mut in_buf := []u8{len: udp_buf_size}
	mut out4_buf := []u8{len: 10 + udp_buf_size}
	mut out6_buf := []u8{len: 22 + udp_buf_size}
	mut tcp_buf := []u8{len: 64}
	mut items := []PollItem{len: 4}

	for {
		items[0] = PollItem{
			fd:     cfd
			events: i16(poll_in)
		}
		items[1] = PollItem{
			fd:     ufd
			events: i16(poll_in)
		}
		items[2] = PollItem{
			fd:     if out4 >= 0 && has_client { out4 } else { -1 }
			events: i16(poll_in)
		}
		items[3] = PollItem{
			fd:     if out6 >= 0 && has_client { out6 } else { -1 }
			events: i16(poll_in)
		}
		ready := poll_items(mut items, idle_timeout_ms) or { break }
		if ready == 0 {
			break
		}
		if (items[0].revents & i16(poll_err | poll_hup | poll_nval)) != 0 {
			break
		}
		if (items[0].revents & i16(poll_in)) != 0 {
			n, _ := raw_recv(cfd, mut tcp_buf)
			if n <= 0 {
				break
			}
		}
		if (items[1].revents & i16(poll_in)) != 0 {
			n, src := udp_recv_from(ufd, mut in_buf) or { continue }
			if !peer_ip.is_zero() && !src.ip.canonical().equal(peer_ip) {
				continue
			}
			client_udp = src
			has_client = true
			dst_ep, off := parse_udp_packet(unsafe { in_buf[..n] }, b.iface, out6 >= 0, mut
				res) or { continue }
			payload := unsafe { in_buf[off..n] }
			if dst_ep.ip.is_v6 {
				if out6 >= 0 {
					udp_send_to(out6, payload, dst_ep) or {}
				}
			} else {
				if out4 >= 0 {
					udp_send_to(out4, payload, dst_ep) or {}
				}
			}
		}
		if (items[2].revents & i16(poll_in)) != 0 {
			n, src := udp_recv_from_slice(out4, mut out4_buf, 10) or { continue }
			csrc := src.ip.canonical()
			out4_buf[0] = 0
			out4_buf[1] = 0
			out4_buf[2] = 0
			out4_buf[3] = atyp_v4
			for i in 0 .. 4 {
				out4_buf[4 + i] = csrc.v4[i]
			}
			out4_buf[8] = u8(src.port >> 8)
			out4_buf[9] = u8(src.port & 0xff)
			udp_send_to(ufd, unsafe { out4_buf[..10 + n] }, client_udp) or {}
		}
		if (items[3].revents & i16(poll_in)) != 0 {
			n, src := udp_recv_from_slice(out6, mut out6_buf, 22) or { continue }
			out6_buf[0] = 0
			out6_buf[1] = 0
			out6_buf[2] = 0
			out6_buf[3] = atyp_v6
			for i in 0 .. 16 {
				out6_buf[4 + i] = src.ip.v6[i]
			}
			out6_buf[20] = u8(src.port >> 8)
			out6_buf[21] = u8(src.port & 0xff)
			udp_send_to(ufd, unsafe { out6_buf[..22 + n] }, client_udp) or {}
		}
	}
}

fn parse_udp_packet(pkt []u8, iface string, allow_v6 bool, mut res Resolver) !(Endpoint, int) {
	if pkt.len < 4 || pkt[2] != 0 {
		return error('bad udp header')
	}
	atyp := pkt[3]
	if atyp == atyp_v4 {
		if pkt.len < 10 {
			return error('short ipv4 udp packet')
		}
		mut v4 := [4]u8{}
		for i in 0 .. 4 {
			v4[i] = pkt[4 + i]
		}
		return Endpoint{
			ip:   IpAddr{
				is_v6: false
				v4:    v4
			}
			port: read_be16(pkt, 8)
		}, 10
	}
	if atyp == atyp_v6 {
		if pkt.len < 22 {
			return error('short ipv6 udp packet')
		}
		mut v6 := [16]u8{}
		for i in 0 .. 16 {
			v6[i] = pkt[4 + i]
		}
		return Endpoint{
			ip:   IpAddr{
				is_v6: true
				v6:    v6
			}
			port: read_be16(pkt, 20)
		}, 22
	}
	if atyp == atyp_domain {
		if pkt.len < 5 {
			return error('short domain udp packet')
		}
		dlen := int(pkt[4])
		hdr_len := 5 + dlen + 2
		if dlen == 0 || pkt.len < hdr_len {
			return error('truncated domain udp packet')
		}
		host := pkt[5..5 + dlen].bytestr()
		port := read_be16(pkt, 5 + dlen)
		ip := res.resolve_one(iface, host, allow_v6)!
		return Endpoint{
			ip:   ip
			port: port
		}, hdr_len
	}
	return error('unsupported udp atyp')
}

fn relay_tcp(cfd int, rfd int, idle_ms int) {
	set_nonblock(cfd, true) or { return }
	set_nonblock(rfd, true) or { return }
	mut c2r := []u8{len: relay_buf_size}
	mut r2c := []u8{len: relay_buf_size}
	mut c2r_off := 0
	mut c2r_len := 0
	mut r2c_off := 0
	mut r2c_len := 0
	mut c_eof := false
	mut r_eof := false
	mut c_shut := false
	mut r_shut := false
	mut items := []PollItem{len: 2}

	for {
		if c_eof && c2r_off == c2r_len && !r_shut {
			shutdown_wr(rfd)
			r_shut = true
		}
		if r_eof && r2c_off == r2c_len && !c_shut {
			shutdown_wr(cfd)
			c_shut = true
		}
		if c_shut && r_shut {
			break
		}

		mut ev0 := i16(0)
		if !c_eof && c2r_off == c2r_len {
			ev0 |= i16(poll_in)
		}
		if r2c_off < r2c_len {
			ev0 |= i16(poll_out)
		}

		mut ev1 := i16(0)
		if !r_eof && r2c_off == r2c_len {
			ev1 |= i16(poll_in)
		}
		if c2r_off < c2r_len {
			ev1 |= i16(poll_out)
		}

		items[0] = PollItem{
			fd:     if ev0 != 0 { cfd } else { -1 }
			events: ev0
		}
		items[1] = PollItem{
			fd:     if ev1 != 0 { rfd } else { -1 }
			events: ev1
		}

		ready := poll_items(mut items, idle_ms) or { break }
		if ready == 0 {
			break
		}
		if (items[0].revents & i16(poll_nval)) != 0 || (items[1].revents & i16(poll_nval)) != 0 {
			break
		}

		if r2c_off < r2c_len && (items[0].revents & i16(poll_out | poll_err | poll_hup)) != 0 {
			ok, noff, nlen := flush_buf(cfd, r2c, r2c_off, r2c_len)
			r2c_off = noff
			r2c_len = nlen
			if !ok {
				break
			}
		}
		if c2r_off < c2r_len && (items[1].revents & i16(poll_out | poll_err | poll_hup)) != 0 {
			ok, noff, nlen := flush_buf(rfd, c2r, c2r_off, c2r_len)
			c2r_off = noff
			c2r_len = nlen
			if !ok {
				break
			}
		}

		if !c_eof && c2r_off == c2r_len
			&& (items[0].revents & i16(poll_in | poll_hup | poll_err)) != 0 {
			n, code := raw_recv(cfd, mut c2r)
			if n > 0 {
				ok, noff, nlen := flush_buf(rfd, c2r, 0, n)
				c2r_off = noff
				c2r_len = nlen
				if !ok {
					break
				}
			} else if n == 0 {
				c_eof = true
			} else if !is_wouldblock(code) && code != err_intr {
				break
			}
		}

		if !r_eof && r2c_off == r2c_len
			&& (items[1].revents & i16(poll_in | poll_hup | poll_err)) != 0 {
			n, code := raw_recv(rfd, mut r2c)
			if n > 0 {
				ok, noff, nlen := flush_buf(cfd, r2c, 0, n)
				r2c_off = noff
				r2c_len = nlen
				if !ok {
					break
				}
			} else if n == 0 {
				r_eof = true
			} else if !is_wouldblock(code) && code != err_intr {
				break
			}
		}
	}
}

fn flush_buf(fd int, buf []u8, off int, total int) (bool, int, int) {
	mut cur := off
	for cur < total {
		n, code := raw_send_slice(fd, buf, cur, total - cur)
		if n > 0 {
			cur += n
			continue
		}
		if n < 0 && code == err_intr {
			continue
		}
		if n < 0 && is_wouldblock(code) {
			return true, cur, total
		}
		return false, cur, total
	}
	return true, 0, 0
}

fn send_reply(fd int, rep u8, ep Endpoint, timeout_ms int) ! {
	mut pkt := []u8{cap: 22}
	pkt << socks_ver
	pkt << rep
	pkt << u8(0x00)
	ip := ep.ip.canonical()
	if ip.is_v6 {
		pkt << atyp_v6
		for b in ip.v6 {
			pkt << b
		}
	} else {
		pkt << atyp_v4
		for b in ip.v4 {
			pkt << b
		}
	}
	pkt << u8(ep.port >> 8)
	pkt << u8(ep.port & 0xff)
	write_all(fd, pkt, timeout_ms)!
}

fn errno_to_reply(code int) u8 {
	if code == err_connrefused {
		return rep_refused
	}
	if code == err_netunreach {
		return rep_net_unreach
	}
	if code == err_hostunreach {
		return rep_host_unreach
	}
	if code == err_timedout {
		return rep_ttl
	}
	return rep_fail
}

fn ct_equal(a []u8, b []u8) bool {
	if a.len == 0 || b.len == 0 {
		return a.len == b.len
	}
	mut diff := u8(if a.len == b.len { 0 } else { 1 })
	for i in 0 .. b.len {
		diff |= a[i % a.len] ^ b[i]
	}
	return diff == 0
}

fn read_be16(buf []u8, off int) u16 {
	return (u16(buf[off]) << 8) | u16(buf[off + 1])
}

fn target_label(t Target) string {
	if t.atyp == atyp_domain {
		return '${t.host}:${t.port}'
	}
	return '${t.ip}:${t.port}'
}

fn zero_ep() Endpoint {
	return Endpoint{}
}