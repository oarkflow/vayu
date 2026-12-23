package vayu

import "net"

// Connection admission: a global cap (Config.MaxConns, default 100000,
// negative = unlimited) and an optional per-source-IP cap
// (Config.MaxConnsPerIP) shared by every TCP transport (goroutine, epoll,
// kqueue, io_uring, IOCP). Without these one client can exhaust file
// descriptors.

const defaultMaxConns = 100000

func connIPKey(conn net.Conn) string {
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		return string(ta.IP.To16())
	}
	if a := conn.RemoteAddr(); a != nil {
		h, _, err := net.SplitHostPort(a.String())
		if err == nil {
			return h
		}
		return a.String()
	}
	return ""
}

// admitConn registers conn as active if limits allow. On false the caller
// must close conn.
func (a *App) admitConn(conn net.Conn) bool {
	key := ""
	perIP := a.cfg.MaxConnsPerIP
	if perIP > 0 {
		key = connIPKey(conn)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.MaxConns > 0 && len(a.active) >= a.cfg.MaxConns {
		a.rejectedConns++
		return false
	}
	if perIP > 0 && key != "" {
		if a.ipConns[key] >= perIP {
			a.rejectedConns++
			return false
		}
		if a.ipConns == nil {
			a.ipConns = map[string]int{}
		}
		if a.connIP == nil {
			a.connIP = map[net.Conn]string{}
		}
		a.ipConns[key]++
		a.connIP[conn] = key
	}
	if a.active == nil {
		a.active = map[net.Conn]bool{}
	}
	a.active[conn] = true
	return true
}

// forgetConn undoes admitConn.
func (a *App) forgetConn(conn net.Conn) {
	a.mu.Lock()
	delete(a.active, conn)
	if key, ok := a.connIP[conn]; ok {
		delete(a.connIP, conn)
		if a.ipConns[key]--; a.ipConns[key] <= 0 {
			delete(a.ipConns, key)
		}
	}
	a.mu.Unlock()
}

// RejectedConns reports connections refused by MaxConns/MaxConnsPerIP.
func (a *App) RejectedConns() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.rejectedConns
}
