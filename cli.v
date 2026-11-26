module main

struct Auth {
	enabled bool
	user    string
	pass    string
}

struct Binding {
	iface string
	addr  Endpoint
	auth  Auth
}

struct Config {
	bindings    []Binding
	dns_servers []Endpoint
	timeout_ms  int
	verbose     bool
	help        bool
}

fn parse_args(args []string) !Config {
	mut raw_specs := []string{}
	mut dns_raw := ''
	mut global_auth := Auth{}
	mut timeout_sec := 10
	mut verbose := false

	mut i := 0
	for i < args.len {
		arg := args[i]
		if arg == '-h' || arg == '--help' {
			return Config{
				help: true
			}
		} else if arg == '-v' || arg == '--verbose' {
			verbose = true
		} else if arg == '-u' || arg == '--auth' {
			i++
			if i >= args.len {
				return error('missing value for ${arg}')
			}
			global_auth = parse_auth(args[i])!
		} else if arg.starts_with('-u=') {
			global_auth = parse_auth(arg[3..])!
		} else if arg.starts_with('--auth=') {
			global_auth = parse_auth(arg[7..])!
		} else if arg == '-d' || arg == '--dns' {
			i++
			if i >= args.len {
				return error('missing value for ${arg}')
			}
			dns_raw = args[i]
		} else if arg.starts_with('-d=') {
			dns_raw = arg[3..]
		} else if arg.starts_with('--dns=') {
			dns_raw = arg[6..]
		} else if arg == '-t' || arg == '--timeout' {
			i++
			if i >= args.len {
				return error('missing value for ${arg}')
			}
			timeout_sec = parse_positive_int(args[i], 'timeout')!
		} else if arg.starts_with('-t=') {
			timeout_sec = parse_positive_int(arg[3..], 'timeout')!
		} else if arg.starts_with('--timeout=') {
			timeout_sec = parse_positive_int(arg[10..], 'timeout')!
		} else if arg.starts_with('-') {
			return error('unknown flag: ${arg}')
		} else {
			raw_specs << arg
		}
		i++
	}

	if raw_specs.len == 0 {
		return error('no interface bindings provided')
	}

	mut bindings := []Binding{cap: raw_specs.len}
	for spec in raw_specs {
		bindings << parse_binding(spec, global_auth)!
	}

	dns_list := if dns_raw.len > 0 {
		parse_dns_list(dns_raw)!
	} else {
		default_dns_servers()
	}

	return Config{
		bindings:    bindings
		dns_servers: dns_list
		timeout_ms:  timeout_sec * 1000
		verbose:     verbose
	}
}

fn default_dns_servers() []Endpoint {
	defaults := ['1.1.1.1', '8.8.8.8', '9.9.9.9', '2606:4700:4700::1111']
	mut out := []Endpoint{cap: defaults.len}
	for item in defaults {
		if ip := parse_ip(item) {
			out << Endpoint{
				ip:   ip
				port: 53
			}
		}
	}
	return out
}

fn parse_dns_list(raw string) ![]Endpoint {
	parts := raw.split(',')
	mut out := []Endpoint{cap: parts.len}
	for p in parts {
		s := p.trim_space()
		if s.len == 0 {
			continue
		}
		out << parse_dns_endpoint(s)!
	}
	if out.len == 0 {
		return error('empty dns server list')
	}
	return out
}

fn parse_dns_endpoint(raw string) !Endpoint {
	if ip := parse_ip(raw) {
		return Endpoint{
			ip:   ip
			port: 53
		}
	}
	if raw.starts_with('[') {
		close := raw.index(']:') or { return error('invalid dns server: ${raw}') }
		ip := parse_ip(raw[1..close])!
		port := parse_port(raw[close + 2..])!
		return Endpoint{
			ip:   ip
			port: port
		}
	}
	colon := raw.last_index(':') or { return error('invalid dns server: ${raw}') }
	ip := parse_ip(raw[..colon])!
	port := parse_port(raw[colon + 1..])!
	return Endpoint{
		ip:   ip
		port: port
	}
}

fn parse_binding(spec string, fallback_auth Auth) !Binding {
	eq := spec.index('=') or { return error('expected iface=port or iface=ip:port, got: ${spec}') }
	iface := spec[..eq].trim_space()
	if iface.len == 0 || iface.len >= 16 {
		return error('invalid interface name: ${iface}')
	}
	mut rhs := spec[eq + 1..].trim_space()
	if rhs.len == 0 {
		return error('missing listen address for ${iface}')
	}
	mut auth := fallback_auth
	if at := rhs.last_index('@') {
		cred := rhs[..at]
		rhs = rhs[at + 1..]
		if cred.len == 0 {
			auth = Auth{}
		} else {
			auth = parse_auth(cred)!
		}
	}
	addr := parse_bind_endpoint(rhs)!
	return Binding{
		iface: iface
		addr:  addr
		auth:  auth
	}
}

fn parse_bind_endpoint(raw string) !Endpoint {
	if raw.len == 0 {
		return error('empty listen address')
	}
	if raw.starts_with('[') {
		close := raw.index(']:') or { return error('invalid ipv6 listen address: ${raw}') }
		ip := parse_ip(raw[1..close])!
		port := parse_port(raw[close + 2..])!
		return Endpoint{
			ip:   ip
			port: port
		}
	}
	if colon := raw.index(':') {
		host := raw[..colon]
		port := parse_port(raw[colon + 1..])!
		ip := if host.len == 0 {
			IpAddr{
				is_v6: false
				v4:    [u8(0), 0, 0, 0]!
			}
		} else {
			parse_ip(host)!
		}
		return Endpoint{
			ip:   ip
			port: port
		}
	}
	port := parse_port(raw)!
	return Endpoint{
		ip:   IpAddr{
			is_v6: false
			v4:    [u8(127), 0, 0, 1]!
		}
		port: port
	}
}

fn parse_auth(raw string) !Auth {
	sep := raw.index(':') or { return error('auth must be user:pass') }
	user := raw[..sep]
	pass := raw[sep + 1..]
	if user.len == 0 || user.len > 255 || pass.len == 0 || pass.len > 255 {
		return error('auth user and pass must be 1..255 bytes')
	}
	return Auth{
		enabled: true
		user:    user
		pass:    pass
	}
}

fn parse_port(raw string) !u16 {
	val := parse_positive_int(raw, 'port')!
	if val > 65535 {
		return error('port out of range: ${raw}')
	}
	return u16(val)
}

fn parse_positive_int(raw string, label string) !int {
	if raw.len == 0 || raw.len > 9 {
		return error('invalid ${label}: ${raw}')
	}
	mut val := 0
	for b in raw {
		if b < `0` || b > `9` {
			return error('invalid ${label}: ${raw}')
		}
		val = val * 10 + int(b - `0`)
	}
	if val <= 0 {
		return error('invalid ${label}: ${raw}')
	}
	return val
}

fn print_usage() {
	println('usage: interfacedo [flags] <iface>=[user:pass@][ip:]port ...')
	println('')
	println('examples:')
	println('  sudo interfacedo wlan0=12334 wlan1=0.0.0.0:5000 -v')
	println('  sudo interfacedo -u admin:secret wlan0=1080 rmnet_data0=0.0.0.0:1081')
	println('  sudo interfacedo wlan0=alice:1234@0.0.0.0:1080 eth0=@1081 -d 1.1.1.1,8.8.8.8')
	println('')
	println('flags:')
	println('  -v, --verbose          log connections and errors')
	println('  -u, --auth user:pass   global socks5 authentication')
	println('  -d, --dns list         comma-separated dns servers (default 1.1.1.1,8.8.8.8,9.9.9.9)')
	println('  -t, --timeout sec      dial/handshake timeout in seconds (default 10)')
	println('  -h, --help             show this help')
}