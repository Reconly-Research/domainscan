package cloudenum

import (
	"context"
	"net"
	"time"
)

// Resolver returns a resolver that prefers Cloudflare DNS for consistent OSINT lookups.
func Resolver() *net.Resolver {
	d := net.Dialer{Timeout: 4 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, "1.1.1.1:53")
		},
	}
}

// HostResolves reports whether the host has at least one A or AAAA record.
func HostResolves(ctx context.Context, r *net.Resolver, host string) bool {
	if r == nil {
		r = net.DefaultResolver
	}
	addrs, err := r.LookupHost(ctx, host)
	return err == nil && len(addrs) > 0
}
