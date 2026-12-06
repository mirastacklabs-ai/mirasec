package endpoint

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"
)

// TLSConnPool is a simple connection pool for TLS connections keyed by endpoint + config.
// It supports Acquire/Release and periodically prunes idle connections.
// Note: This pool reuses fully negotiated TLS connections only for the same endpoint
// and compatible TLS config (min/max versions, serverName, and InsecureSkipVerify).
// It is intentionally conservative to avoid incorrect reuse across differing TLS params.

type pooledConn struct {
	conn     *tls.Conn
	lastUsed time.Time
}

type TLSConnPool struct {
	mu        sync.Mutex
	pools     map[string][]*pooledConn
	maxIdle   int
	idleTime  time.Duration
	dials     int // for observability and tests
	closed    bool
	pruneStop chan struct{}
}

// NewTLSConnPool creates a new pool. maxIdle is the maximum idle connections kept per key.
// idleTime is the duration after which idle connections are pruned.
func NewTLSConnPool(maxIdle int, idleTime time.Duration) *TLSConnPool {
	p := &TLSConnPool{pools: map[string][]*pooledConn{}, maxIdle: maxIdle, idleTime: idleTime, pruneStop: make(chan struct{})}
	go p.pruneLoop()
	return p
}

func (p *TLSConnPool) pruneLoop() {
	t := time.NewTicker(p.idleTime / 2)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			p.prune()
		case <-p.pruneStop:
			return
		}
	}
}

func (p *TLSConnPool) prune() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	now := time.Now()
	for k, list := range p.pools {
		out := list[:0]
		for _, pc := range list {
			if pc == nil || now.Sub(pc.lastUsed) > p.idleTime {
				if pc != nil && pc.conn != nil {
					_ = pc.conn.Close()
				}
				continue
			}
			out = append(out, pc)
		}
		if len(out) == 0 {
			delete(p.pools, k)
		} else {
			p.pools[k] = out
		}
	}
}

func (p *TLSConnPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.pruneStop)
	for _, list := range p.pools {
		for _, pc := range list {
			if pc != nil && pc.conn != nil {
				_ = pc.conn.Close()
			}
		}
	}
	p.pools = map[string][]*pooledConn{}
	// Clear package-level default if this pool was the default
	if defaultConnPool == p {
		defaultConnPool = nil
	}
	p.mu.Unlock()
}

// Acquire returns a TLS connection for the endpoint/config, either from the pool or a new one.
func (p *TLSConnPool) Acquire(ctx context.Context, endpoint string, config *tls.Config, timeout time.Duration) (*tls.Conn, error) {
	if p == nil {
		// Just dial directly
		d := &net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(d, "tcp", endpoint, config)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
	key := poolKey(endpoint, config)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, fmt.Errorf("pool closed")
	}
	// Pop from pool if available
	list := p.pools[key]
	if len(list) > 0 {
		pc := list[len(list)-1]
		p.pools[key] = list[:len(list)-1]
		p.mu.Unlock()
		return pc.conn, nil
	}
	p.mu.Unlock()
	// Dial a new one
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", endpoint, config)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.dials++
	p.mu.Unlock()
	return conn, nil
}

// Release returns a connection to the pool (if there is capacity) or closes it.
func (p *TLSConnPool) Release(endpoint string, config *tls.Config, conn *tls.Conn) error {
	if conn == nil {
		return nil
	}
	if p == nil {
		return conn.Close()
	}
	key := poolKey(endpoint, config)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return conn.Close()
	}
	list := p.pools[key]
	if len(list) < p.maxIdle {
		p.pools[key] = append(list, &pooledConn{conn: conn, lastUsed: time.Now()})
		return nil
	}
	// pool is at capacity, close the connection
	return conn.Close()
}

// Dials returns number of dials performed (useful for tests).
func (p *TLSConnPool) Dials() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dials
}

// poolKey generates a conservative key based on endpoint and select TLS config fields.
func poolKey(endpoint string, cfg *tls.Config) string {
	min := 0
	max := 0
	if cfg != nil {
		min = int(cfg.MinVersion)
		max = int(cfg.MaxVersion)
	}
	sn := ""
	if cfg != nil && cfg.ServerName != "" {
		sn = cfg.ServerName
	}
	iskip := false
	if cfg != nil && cfg.InsecureSkipVerify {
		iskip = true
	}
	return fmt.Sprintf("%s|v%d-%d|sn=%s|iskip=%t", endpoint, min, max, sn, iskip)
}
