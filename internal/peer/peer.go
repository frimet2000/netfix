// Package peer implements the agent-to-agent transport: a small framed RPC
// over plain TCP on a custom port (47654+), optionally sealed with AES-GCM
// using the shared pairing key. This is the channel that keeps working when
// SMB/NetBIOS between the two machines is broken — the agents can still talk,
// exchange diagnostics and drive repairs on the far side.
package peer

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxFrame = 1 << 20

// frame layout: [4-byte BE length][payload] where payload is JSON (plain) or
// 12-byte nonce + AES-GCM sealed JSON when a key is configured.

// Message envelopes.
type Hello struct {
	Kind      string `json:"kind"` // "hello"
	NodeID    string `json:"nodeId"`
	Name      string `json:"name"`
	IP        string `json:"ip"`
	AgentPort int    `json:"agentPort"`
	Version   string `json:"version"`
}

type Request struct {
	ID     string          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type Handler func(ctx context.Context, method string, params json.RawMessage) (any, error)

type Logger interface {
	Info(src, format string, args ...any)
	Warn(src, format string, args ...any)
	Debug(src, format string, args ...any)
}

// Server accepts inbound agent connections and serves RPC.
type Server struct {
	port    int
	keyMu   sync.RWMutex
	key     []byte // derived AES key, nil = plaintext (unpaired)
	handler Handler
	lg      Logger
	self    Hello

	mu    sync.Mutex
	conns map[string]net.Conn // keyed by remote addr
}

func NewServer(port int, key []byte, self Hello, h Handler, lg Logger) *Server {
	return &Server{
		port:    port,
		key:     key,
		handler: h,
		lg:      lg,
		self:    self,
		conns:   map[string]net.Conn{},
	}
}

func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", s.port))
	if err != nil {
		return fmt.Errorf("listen tcp %d: %w", s.port, err)
	}
	s.lg.Info("peer", "accepting peer connections on :%d", s.port)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			go s.serve(ctx, c)
		}
	}()
	return nil
}

// serve reads frames and answers requests until the connection drops.
func (s *Server) serve(ctx context.Context, c net.Conn) {
	defer func() {
		_ = c.Close()
	}()
	// Responses are written from concurrent handler goroutines; a frame is
	// two Writes (header + payload), so they must not interleave.
	var wmu sync.Mutex
	// plain marks a connection from an agent without our key (older or not
	// yet paired). It may only use PlainMethods; replies stay unencrypted.
	plain := false
	for {
		if ctx.Err() != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(90 * time.Second))
		payload, err := readFrame(c)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.lg.Debug("peer", "connection closed (%s): %v", c.RemoteAddr(), err)
			}
			return
		}
		var data []byte
		if plain {
			data = payload
		} else if data, err = s.unseal(payload); err != nil {
			if s.getKey() != nil && json.Valid(payload) {
				plain = true // unpaired peer speaking clear text
				data = payload
			} else {
				s.lg.Warn("peer", "unreadable frame from %s (possible key mismatch): %v", c.RemoteAddr(), err)
				return
			}
		}
		var req Request
		if json.Unmarshal(data, &req) != nil {
			return
		}
		if req.ID == "" || req.Method == "" {
			// Not an RPC — this is the dialer's Hello handshake frame.
			var h Hello
			if json.Unmarshal(data, &h) == nil && h.Name != "" {
				s.lg.Info("peer", "hello from %s (%s)", h.Name, h.IP)
			}
			continue
		}
		connPlain := plain
		go func() {
			res := Response{ID: req.ID}
			if connPlain && s.getKey() != nil && !PlainMethods[req.Method] {
				res.Error = "encrypted NetFix channel required for " + req.Method
				raw, _ := json.Marshal(res)
				wmu.Lock()
				_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
				_ = writeFrame(c, raw)
				wmu.Unlock()
				return
			}
			resCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			out, err := s.handler(resCtx, req.Method, req.Params)
			if err != nil {
				res.OK = false
				res.Error = err.Error()
			} else {
				res.OK = true
				if b, e := json.Marshal(out); e == nil {
					res.Result = b
				}
			}
			raw, _ := json.Marshal(res)
			if !connPlain {
				raw = s.seal(raw)
			}
			wmu.Lock()
			_ = c.SetWriteDeadline(time.Now().Add(30 * time.Second))
			_ = writeFrame(c, raw)
			wmu.Unlock()
		}()
	}
}

// PlainMethods are the only RPCs a paired agent answers on an unencrypted
// connection: enough for an older or new, unpaired computer to see us and
// download a (signed) update — after which it gets paired. Nothing that
// changes this computer or reveals secrets is on the list.
var PlainMethods = map[string]bool{
	"ping":         true,
	"update.info":  true,
	"update.chunk": true,
}

// Client is an outbound connection with a request/response correlation.
type Client struct {
	conn    net.Conn
	key     []byte
	mu      sync.Mutex
	wmu     sync.Mutex // serializes frame writes from concurrent Calls
	nextID  atomic.Uint64
	pending map[string]chan Response
	done    chan struct{}
	log     Logger
}

// Dial connects to a peer agent and returns a live client; it immediately
// sends a Hello so the far side can log who we are.
func Dial(ctx context.Context, addr string, key []byte, self Hello, lg Logger) (*Client, error) {
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cl := &Client{
		conn:    conn,
		key:     key,
		pending: map[string]chan Response{},
		done:    make(chan struct{}),
		log:     lg,
	}
	hb, _ := json.Marshal(self)
	_ = writeFrame(conn, cl.sealRaw(hb))
	go cl.readLoop()
	return cl, nil
}

func (cl *Client) readLoop() {
	defer close(cl.done)
	for {
		_ = cl.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		payload, err := readFrame(cl.conn)
		if err != nil {
			return
		}
		data, err := unseal(cl.key, payload)
		if err != nil {
			return
		}
		// Two shapes arrive: Hello from the server side (accepted reading our
		// hello) or a Response to one of our requests.
		var resp Response
		if json.Unmarshal(data, &resp) == nil && resp.ID != "" {
			cl.mu.Lock()
			ch, ok := cl.pending[resp.ID]
			delete(cl.pending, resp.ID)
			cl.mu.Unlock()
			if ok {
				ch <- resp
			}
		}
	}
}

// Call issues an RPC and waits for the response.
func (cl *Client) Call(ctx context.Context, method string, params any, out any) error {
	id := fmt.Sprintf("%d", cl.nextID.Add(1))
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	req, _ := json.Marshal(Request{ID: id, Method: method, Params: raw})

	ch := make(chan Response, 1)
	cl.mu.Lock()
	cl.pending[id] = ch
	cl.mu.Unlock()

	cl.wmu.Lock()
	_ = cl.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	err := writeFrame(cl.conn, cl.sealRaw(req))
	cl.wmu.Unlock()
	if err != nil {
		cl.mu.Lock()
		delete(cl.pending, id)
		cl.mu.Unlock()
		return fmt.Errorf("send %s: %w", method, err)
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-cl.done:
		return errors.New("connection closed")
	case resp := <-ch:
		if !resp.OK {
			return errors.New(resp.Error)
		}
		if out != nil && len(resp.Result) > 0 {
			return json.Unmarshal(resp.Result, out)
		}
		return nil
	}
}

func (cl *Client) Close() {
	_ = cl.conn.Close()
}

// ---- frame codec ----

func writeFrame(w net.Conn, payload []byte) error {
	if len(payload) > maxFrame {
		return errors.New("frame too large")
	}
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(payload)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r net.Conn) ([]byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n == 0 || n > maxFrame {
		return nil, fmt.Errorf("bad frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// ---- sealing ----

func (c *Server) seal(p []byte) []byte            { return seal(c.getKey(), p) }
func (c *Server) unseal(p []byte) ([]byte, error) { return unseal(c.getKey(), p) }

func (c *Server) getKey() []byte {
	c.keyMu.RLock()
	defer c.keyMu.RUnlock()
	return c.key
}

// SetKey switches the channel key at runtime (pairing). Connections made
// with the old key fail on their next frame and are re-dialled.
func (c *Server) SetKey(key []byte) {
	c.keyMu.Lock()
	c.key = key
	c.keyMu.Unlock()
}
func (cl *Client) sealRaw(p []byte) []byte { return seal(cl.key, p) }

// seal/unseal defined in kdf.go with key derivation.
