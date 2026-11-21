module main

import sync
import time

const dns_type_a = u16(1)
const dns_type_aaaa = u16(28)
const dns_class_in = u16(1)
const dns_rcode_nxdomain = u8(3)
const dns_min_ttl_ms = i64(15_000)
const dns_max_ttl_ms = i64(300_000)
const dns_cache_limit = 2048

struct CacheItem {
	addrs   []IpAddr
	expires i64
}

struct DnsReply {
	addrs     []IpAddr
	ttl       u32
	nxdomain  bool
	truncated bool
}

@[heap]
struct Resolver {
	servers    []Endpoint
	timeout_ms int
mut:
	mu    &sync.Mutex = sync.new_mutex()
	cache map[string]CacheItem
	txid  u16
}

fn new_resolver(servers []Endpoint, timeout_ms int) &Resolver {
	return &Resolver{
		servers:    servers
		timeout_ms: timeout_ms
		txid:       u16(time.sys_mono_now() & 0xffff)
	}
}

fn (mut r Resolver) next_txid() u16 {
	r.mu.lock()
	defer {
		r.mu.unlock()
	}
	r.txid = u16((u32(r.txid) * 25173 + 13849) & 0xffff)
	if r.txid == 0 {
		r.txid = 1
	}
	return r.txid
}

fn (mut r Resolver) cache_get(key string) ?[]IpAddr {
	r.mu.lock()
	defer {
		r.mu.unlock()
	}
	if item := r.cache[key] {
		if now_ms() < item.expires {
			return item.addrs.clone()
		}
		r.cache.delete(key)
	}
	return none
}

fn (mut r Resolver) cache_put(key string, addrs []IpAddr, ttl_sec u32) {
	if addrs.len == 0 {
		return
	}
	now := now_ms()
	mut ttl_ms := i64(ttl_sec) * 1000
	if ttl_ms < dns_min_ttl_ms {
		ttl_ms = dns_min_ttl_ms
	} else if ttl_ms > dns_max_ttl_ms {
		ttl_ms = dns_max_ttl_ms
	}
	r.mu.lock()
	defer {
		r.mu.unlock()
	}
	if r.cache.len >= dns_cache_limit {
		mut expired := []string{}
		for k, v in r.cache {
			if now >= v.expires {
				expired << k
			}
		}
		for k in expired {
			r.cache.delete(k)
		}
		if r.cache.len >= dns_cache_limit {
			r.cache.clear()
		}
	}
	r.cache[key] = CacheItem{
		addrs:   addrs.clone()
		expires: now + ttl_ms
	}
}

fn (mut r Resolver) query_records(iface string, host string, qtype u16) !([]IpAddr, bool) {
	name := host.trim_right('.').to_lower()
	if name.len == 0 {
		return error('empty hostname')
	}
	key := '${iface}\x00${qtype}\x00${name}'
	if cached := r.cache_get(key) {
		return cached, false
	}
	per_srv_ms := if r.timeout_ms > 3000 { 3000 } else { r.timeout_ms }
	mut last_err := 'dns lookup failed'
	for srv in r.servers {
		id := r.next_txid()
		req := encode_query(id, name, qtype)!
		raw := query_udp(iface, srv, id, req, per_srv_ms) or {
			last_err = err.msg()
			continue
		}
		mut rep := decode_reply(raw, qtype) or {
			last_err = err.msg()
			continue
		}
		if rep.truncated {
			tcp_raw := query_tcp(iface, srv, id, req, per_srv_ms) or {
				last_err = err.msg()
				continue
			}
			rep = decode_reply(tcp_raw, qtype) or {
				last_err = err.msg()
				continue
			}
		}
		if rep.nxdomain {
			return []IpAddr{}, true
		}
		if rep.addrs.len > 0 {
			r.cache_put(key, rep.addrs, rep.ttl)
		}
		return rep.addrs, false
	}
	return error(last_err)
}

fn (mut r Resolver) resolve_one(iface string, host string, allow_v6 bool) !IpAddr {
	if ip := parse_ip(host) {
		return ip
	}
	v4, nx := r.query_records(iface, host, dns_type_a) or { []IpAddr{}, false }
	if v4.len > 0 {
		return v4[0]
	}
	if nx {
		return error('nxdomain: ${host}')
	}
	if allow_v6 {
		v6, _ := r.query_records(iface, host, dns_type_aaaa)!
		if v6.len > 0 {
			return v6[0]
		}
	}
	return error('no records for ${host}')
}

fn encode_query(id u16, host string, qtype u16) ![]u8 {
	if host.len == 0 || host.len > 253 {
		return error('invalid hostname length')
	}
	labels := host.split('.')
	mut pkt := []u8{cap: 18 + host.len}
	pkt << u8(id >> 8)
	pkt << u8(id & 0xff)
	pkt << u8(0x01)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x01)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	pkt << u8(0x00)
	for label in labels {
		if label.len == 0 || label.len > 63 {
			return error('invalid dns label')
		}
		pkt << u8(label.len)
		for b in label {
			pkt << b
		}
	}
	pkt << u8(0x00)
	pkt << u8(qtype >> 8)
	pkt << u8(qtype & 0xff)
	pkt << u8(0x00)
	pkt << u8(dns_class_in)
	return pkt
}

fn query_udp(iface string, srv Endpoint, id u16, req []u8, timeout_ms int) ![]u8 {
	fd := open_udp_connected_iface(srv, iface)!
	defer {
		close_fd(fd)
	}
	sent, scode := raw_send(fd, req)
	if sent != req.len {
		if scode != 0 {
			return error_with_code(err_msg(scode), scode)
		}
		return error('short dns udp send')
	}
	deadline := now_ms() + i64(timeout_ms)
	mut buf := []u8{len: 4096}
	for {
		rem := int(deadline - now_ms())
		if rem <= 0 {
			return error_with_code('dns timeout', err_timedout)
		}
		ready := wait_poll(fd, i16(poll_in), rem)!
		if !ready {
			return error_with_code('dns timeout', err_timedout)
		}
		n, rcode := raw_recv(fd, mut buf)
		if n < 0 {
			if rcode == err_intr {
				continue
			}
			return error_with_code(err_msg(rcode), rcode)
		}
		if n < 12 {
			continue
		}
		if buf[0] != u8(id >> 8) || buf[1] != u8(id & 0xff) {
			continue
		}
		if (buf[2] & 0x80) == 0 {
			continue
		}
		return buf[..n].clone()
	}
	return error('dns failed')
}

fn query_tcp(iface string, srv Endpoint, id u16, req []u8, timeout_ms int) ![]u8 {
	fd := dial_tcp_iface(srv, iface, timeout_ms)!
	defer {
		close_fd(fd)
	}
	mut frame := []u8{cap: 2 + req.len}
	frame << u8(req.len >> 8)
	frame << u8(req.len & 0xff)
	frame << req
	write_all(fd, frame, timeout_ms)!
	mut hdr := []u8{len: 2}
	read_exact(fd, mut hdr, timeout_ms)!
	rlen := (int(hdr[0]) << 8) | int(hdr[1])
	if rlen < 12 {
		return error('short dns tcp reply')
	}
	mut resp := []u8{len: rlen}
	read_exact(fd, mut resp, timeout_ms)!
	if resp[0] != u8(id >> 8) || resp[1] != u8(id & 0xff) || (resp[2] & 0x80) == 0 {
		return error('mismatched dns tcp reply')
	}
	return resp
}

fn skip_name(pkt []u8, start int) !int {
	mut pos := start
	for {
		if pos >= pkt.len {
			return error('truncated dns name')
		}
		b := pkt[pos]
		if b == 0 {
			return pos + 1
		}
		if (b & 0xc0) == 0xc0 {
			if pos + 2 > pkt.len {
				return error('truncated dns pointer')
			}
			return pos + 2
		}
		if (b & 0xc0) != 0 {
			return error('invalid dns label')
		}
		pos += 1 + int(b)
	}
	return error('invalid dns name')
}

fn decode_reply(resp []u8, want u16) !DnsReply {
	if resp.len < 12 {
		return error('short dns reply')
	}
	if (resp[2] & 0x02) != 0 {
		return DnsReply{
			truncated: true
		}
	}
	rcode := resp[3] & 0x0f
	if rcode == dns_rcode_nxdomain {
		return DnsReply{
			nxdomain: true
		}
	}
	if rcode != 0 {
		return error('dns rcode ${rcode}')
	}
	qdcount := (int(resp[4]) << 8) | int(resp[5])
	ancount := (int(resp[6]) << 8) | int(resp[7])
	mut pos := 12
	for _ in 0 .. qdcount {
		pos = skip_name(resp, pos)!
		if pos + 4 > resp.len {
			return error('truncated dns question')
		}
		pos += 4
	}
	mut addrs := []IpAddr{}
	mut min_ttl := u32(300)
	for _ in 0 .. ancount {
		pos = skip_name(resp, pos)!
		if pos + 10 > resp.len {
			break
		}
		rtype := (u16(resp[pos]) << 8) | u16(resp[pos + 1])
		rclass := (u16(resp[pos + 2]) << 8) | u16(resp[pos + 3])
		ttl := (u32(resp[pos + 4]) << 24) | (u32(resp[pos + 5]) << 16) | (u32(resp[pos + 6]) << 8) | u32(resp[pos + 7])
		rdlen := (int(resp[pos + 8]) << 8) | int(resp[pos + 9])
		pos += 10
		if pos + rdlen > resp.len {
			break
		}
		if rclass == dns_class_in && rtype == want {
			if want == dns_type_a && rdlen == 4 {
				mut v4 := [4]u8{}
				for i in 0 .. 4 {
					v4[i] = resp[pos + i]
				}
				addrs << IpAddr{
					is_v6: false
					v4:    v4
				}
				if ttl > 0 && ttl < min_ttl {
					min_ttl = ttl
				}
			} else if want == dns_type_aaaa && rdlen == 16 {
				mut v6 := [16]u8{}
				for i in 0 .. 16 {
					v6[i] = resp[pos + i]
				}
				addrs << IpAddr{
					is_v6: true
					v6:    v6
				}
				if ttl > 0 && ttl < min_ttl {
					min_ttl = ttl
				}
			}
		}
		pos += rdlen
	}
	return DnsReply{
		addrs: addrs
		ttl:   min_ttl
	}
}