module main

import os

fn main() {
	os.signal_ignore(.pipe)
	cfg := parse_args(os.args[1..]) or {
		eprintln('interfacedo: ${err}')
		eprintln('run with -h for usage')
		exit(1)
	}
	if cfg.help {
		print_usage()
		return
	}

	for b in cfg.bindings {
		check_bind_device(b.iface) or {
			if err.code() == err_perm || err.code() == err_acces {
				eprintln('interfacedo: ${b.iface}: permission denied (need root or CAP_NET_RAW)')
				exit(1)
			}
			if err.code() == err_nodev || !iface_exists(b.iface) {
				eprintln('interfacedo: warning: interface ${b.iface} not present yet')
			}
		}
	}

	mut listeners := []int{cap: cfg.bindings.len}
	for b in cfg.bindings {
		lfd := open_listener(b.addr) or {
			for fd in listeners {
				close_fd(fd)
			}
			eprintln('interfacedo: listen ${b.addr} (${b.iface}): ${err}')
			exit(1)
		}
		listeners << lfd
		tag := if b.auth.enabled { ' [auth]' } else { '' }
		println('${b.iface} -> socks5://${b.addr}${tag}')
	}

	mut res := new_resolver(cfg.dns_servers, cfg.timeout_ms)
	mut workers := []thread{cap: listeners.len}
	for i, lfd in listeners {
		workers << spawn serve_listener(lfd, cfg.bindings[i], mut res, cfg.timeout_ms,
			cfg.verbose)
	}
	workers.wait()
}