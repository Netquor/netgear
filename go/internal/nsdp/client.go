// This file carries the request/response transport for unicast NSDP: one
// device, one address, a password for writes. Discovery stays in the discover
// package, which broadcasts and does not need any of this.
package nsdp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// DefaultPort is the UDP port a switch listens on for NSDP requests.
const DefaultPort = 63322

// ErrNoResponse means the device did not answer. It is separate from a parse
// failure because it usually means the host is not on the same segment: NSDP is
// a layer-2 protocol and does not cross a router.
var ErrNoResponse = errors.New("nsdp: no response from device (NSDP does not cross routers; run this on the switch's own segment)")

// Client talks to one switch by MAC and IP address. It is safe to reuse: every
// exchange opens its own socket, so an interrupted call leaves nothing behind.
type Client struct {
	// DeviceMAC addresses the switch. A nil value addresses whichever device
	// answers at DeviceIP.
	DeviceMAC net.HardwareAddr
	// DeviceIP is where packets are sent. The switch may answer from any
	// source address; the reply is matched on the device MAC.
	DeviceIP net.IP
	// HostMAC identifies this manager. Nil uses a locally administered address.
	HostMAC net.HardwareAddr
	// Password authenticates writes. Reads ignore it.
	Password string
	// Timeout bounds one attempt. Default 2 seconds.
	Timeout time.Duration
	// Attempts is the number of transmissions before giving up. Default 2.
	Attempts int
	// Port overrides the destination UDP port; DefaultPort when zero.
	Port int
	// Verify rereads the switch after a write and reports a mismatch. It is on
	// by default: a write result of 0 only says the packet was accepted.
	Verify bool
	// Logf, when set, receives one line per transmission and reply.
	Logf func(string, ...any)

	sequence uint16
}

// New returns a client for one switch.
func New(deviceMAC net.HardwareAddr, deviceIP net.IP, password string) *Client {
	return &Client{
		DeviceMAC: append(net.HardwareAddr(nil), deviceMAC...),
		DeviceIP:  append(net.IP(nil), deviceIP...),
		Password:  password,
		Verify:    true,
	}
}

// Read asks the device for the listed types and returns its answer.
func (c *Client) Read(ctx context.Context, types ...uint16) (*Message, error) {
	want := make([]TLV, len(types))
	for i, t := range types {
		want[i] = TLV{Type: t}
	}
	msg, err := c.exchange(ctx, opRead, want)
	if err != nil {
		return nil, err
	}
	if msg.Result != 0 {
		return msg, &Failure{Code: msg.Result, TLVType: msg.FailedTLV}
	}
	return msg, nil
}

// Write sends value TLVs after authenticating. It returns the switch's reply
// and an error when the reply carries a non-zero result.
func (c *Client) Write(ctx context.Context, values ...TLV) (*Message, error) {
	body := make([]TLV, 0, len(values)+1)
	if c.Password != "" {
		body = append(body, TLVAuth(c.Password))
	}
	body = append(body, values...)
	msg, err := c.exchange(ctx, opWrite, body)
	if err != nil {
		return nil, err
	}
	if msg.Result != 0 {
		return msg, &Failure{Code: msg.Result, TLVType: msg.FailedTLV}
	}
	return msg, nil
}

// exchange sends one request and waits for the matching reply.
func (c *Client) exchange(ctx context.Context, op byte, tlvs []TLV) (*Message, error) {
	if len(c.DeviceIP) == 0 {
		return nil, errors.New("nsdp: no device address")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, fmt.Errorf("nsdp: open socket: %w", err)
	}
	defer conn.Close()

	port := c.Port
	if port == 0 {
		port = DefaultPort
	}
	dest := &net.UDPAddr{IP: c.DeviceIP, Port: port}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	attempts := c.Attempts
	if attempts <= 0 {
		attempts = 2
	}
	want := byte(opReadReply)
	if op == opWrite {
		want = opWriteReply
	}
	host := c.HostMAC
	if len(host) != 6 {
		// A locally administered address is enough: nothing replies to it,
		// and switches do not filter on the manager MAC unless an ACL names it.
		host = net.HardwareAddr{0x02, 0x4e, 0x53, 0x44, 0x50, 0x01}
	}

	buf := make([]byte, 4096)
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.sequence++
		pkt := buildRequest(op, c.DeviceMAC, host, c.sequence, tlvs)
		if c.Logf != nil {
			c.Logf("nsdp: send op=%d seq=%d len=%d to %s (%d bytes of TLVs)", op, c.sequence, len(pkt), dest, len(tlvs))
		}
		if _, err := conn.WriteToUDP(pkt, dest); err != nil {
			return nil, fmt.Errorf("nsdp: send: %w", err)
		}
		deadline := time.Now().Add(timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		for {
			if err := conn.SetReadDeadline(deadline); err != nil {
				return nil, err
			}
			n, _, err := conn.ReadFromUDP(buf)
			if err != nil {
				var netErr net.Error
				if errors.As(err, &netErr) && netErr.Timeout() {
					break
				}
				lastErr = err
				break
			}
			msg, err := Parse(buf[:n])
			if err != nil {
				continue // a stray datagram; keep waiting for ours
			}
			if msg.Operation != want {
				continue
			}
			if len(c.DeviceMAC) == 6 && len(msg.DeviceMAC) == 6 && !bytes.Equal(msg.DeviceMAC, c.DeviceMAC) {
				continue // another switch answered; not ours
			}
			if c.Logf != nil {
				c.Logf("nsdp: reply op=%d result=%d TLVs=%d from %s", msg.Operation, msg.Result, len(msg.TLVs), msg.DeviceMAC)
			}
			return msg, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("nsdp: receive: %w", lastErr)
	}
	return nil, ErrNoResponse
}

// Ping reads the model TLV, which every supported switch answers. It is the
// cheapest way to find out whether NSDP is reachable at all.
func (c *Client) Ping(ctx context.Context) (string, error) {
	msg, err := c.Read(ctx, TypeDeviceModel)
	if err != nil {
		return "", err
	}
	model := msg.String(TypeDeviceModel)
	if model == "" {
		return "", errors.New("nsdp: device answered without a model")
	}
	return model, nil
}
