// HomelabOS Agent sends read-only snapshots over outbound TLS. No listener or shell.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const version = "0.1.0"
const serverName = "homelabos-core"

type Config struct {
	Core string     `json:"core"`
	Name string     `json:"name"`
	PVE  *PVEConfig `json:"pve,omitempty"`
}
type Identity struct{ Key, Cert, CA string }
type Reply struct {
	OK   bool   `json:"ok"`
	Cert string `json:"cert"`
	CA   string `json:"ca"`
}

func exchange(ctx context.Context, address string, tc *tls.Config, body any) (Reply, error) {
	var reply Reply
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > 524288 {
		return reply, errors.New("invalid or oversized snapshot")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := tls.Dialer{Config: tc}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err = conn.Write(append(raw, '\n')); err != nil {
		return reply, err
	}
	if err = json.NewDecoder(io.LimitReader(conn, 16384)).Decode(&reply); err != nil {
		return reply, err
	}
	if !reply.OK {
		return reply, errors.New("core rejected request, check pairing or revocation")
	}
	return reply, nil
}

func (id Identity) tlsConfig() (*tls.Config, error) {
	pair, err := tls.X509KeyPair([]byte(id.Cert), []byte(id.Key))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(id.CA)) {
		return nil, errors.New("missing core CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName, RootCAs: roots, Certificates: []tls.Certificate{pair}}, nil
}

func pair(ctx context.Context, cfg Config, code, path string) error {
	token, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || len(token) != 48 {
		return errors.New("invalid pairing code")
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		return errors.New("identity exists or cannot be accessed; revoke and remove it before pairing again")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	// The out-of-band code pins the exact server certificate before any
	// enrollment secret is transmitted. Subsequent sessions use normal PKI.
	tc := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) > 0 {
				got := sha256.Sum256(s.PeerCertificates[0].Raw)
				if subtle.ConstantTimeCompare(got[:], token[:32]) == 1 {
					return nil
				}
			}
			return errors.New("core certificate pin mismatch")
		}}
	reply, err := exchange(ctx, cfg.Core, tc, map[string]any{"op": "pair", "secret": base64.RawURLEncoding.EncodeToString(token[32:]), "name": cfg.Name, "key": pub})
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	id := Identity{Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), Cert: reply.Cert, CA: reply.CA}
	if _, err = id.tlsConfig(); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(id)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func run() error {
	path := flag.String("config", "/etc/homelabos-agent/agent.json", "configuration file")
	identity := flag.String("identity", "/var/lib/homelabos-agent/identity.json", "identity file")
	flag.Parse()
	mode := flag.Arg(0)
	if flag.NArg() != 1 || (mode != "pair" && mode != "run" && mode != "once") {
		return errors.New("usage: homelabos-agent [flags] pair|run|once")
	}
	data, err := os.ReadFile(*path)
	if err != nil {
		return err
	}
	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cfg) != nil || decoder.Decode(new(any)) != io.EOF || cfg.Name == "" || len(cfg.Name) > 64 {
		return errors.New("check agent.json and name (1-64 bytes)")
	}
	if _, _, err = net.SplitHostPort(cfg.Core); err != nil {
		return errors.New("core must be host:port")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if mode == "pair" {
		if err = os.MkdirAll(filepath.Dir(*identity), 0700); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Paste the one-time pairing code from Dashboard Settings > Agents:")
		code, _ := bufio.NewReader(io.LimitReader(os.Stdin, 256)).ReadString('\n')
		if err = pair(ctx, cfg, strings.TrimSpace(code), *identity); err != nil {
			return err
		}
		fmt.Println("Paired with HomelabOS.")
		return nil
	}
	var id Identity
	raw, err := os.ReadFile(*identity)
	if err != nil || json.Unmarshal(raw, &id) != nil {
		return errors.New("run pair first")
	}
	tc, err := id.tlsConfig()
	if err != nil {
		return err
	}
	var collector *Collector
	if cfg.PVE != nil {
		collector, err = newCollector(*cfg.PVE)
		if err != nil {
			return err
		}
	}
	for {
		metrics := map[string]Snapshot{}
		if collector != nil {
			metrics["pve"] = collector.poll(ctx)
		}
		_, err = exchange(ctx, cfg.Core, tc, map[string]any{"op": "report", "version": version, "metrics": metrics})
		if mode == "once" {
			if err != nil {
				return err
			}
			if problem := metrics["pve"].Error; problem != "" {
				return errors.New(problem)
			}
			fmt.Println("Report accepted.")
			return nil
		}
		if err != nil {
			log.Print("report failed: ", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(15 * time.Second):
		}
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
