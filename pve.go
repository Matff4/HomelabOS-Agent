package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type PVEConfig struct {
	URL       string `json:"url"`
	TokenID   string `json:"token_id"`
	TokenFile string `json:"token_file"`
	CAFile    string `json:"ca_file"`
}

type Collector struct {
	client         *http.Client
	endpoint, auth string
}

// Only these fields cross the collector boundary. Exclude tags, descriptions,
// storage paths, network addresses, raw errors and arbitrary upstream fields.
type Resource struct {
	Type         string   `json:"type"`
	Node         string   `json:"node"`
	Name         string   `json:"name,omitempty"`
	ID           int      `json:"vmid,omitempty"`
	Status       string   `json:"status"`
	CPU          *float64 `json:"cpu,omitempty"`
	CPUs         int      `json:"maxcpu,omitempty"`
	Memory       *uint64  `json:"mem,omitempty"`
	Capacity     uint64   `json:"maxmem,omitempty"`
	Uptime       *uint64  `json:"uptime,omitempty"`
	Disk         *uint64  `json:"disk,omitempty"`
	DiskCapacity uint64   `json:"maxdisk,omitempty"`
	Storage      string   `json:"storage,omitempty"`
	Shared       int      `json:"shared,omitempty"`
	Template     int      `json:"template,omitempty"`
}

type Snapshot struct {
	Resources []Resource `json:"resources"`
	Error     string     `json:"error,omitempty"`
}

func newCollector(cfg PVEConfig) (*Collector, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("pve.url must be an HTTPS origin")
	}
	if !strings.Contains(cfg.TokenID, "!") || !strings.Contains(cfg.TokenID, "@") || strings.ContainsAny(cfg.TokenID, " =\r\n") {
		return nil, errors.New("expected user@realm!token")
	}
	secret, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return nil, errors.New("cannot read PVE token file")
	}
	token := strings.TrimSpace(string(secret))
	if token == "" || strings.ContainsAny(token, " \r\n") {
		return nil, errors.New("invalid PVE token file")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		ca, err := os.ReadFile(cfg.CAFile)
		tc.RootCAs = x509.NewCertPool()
		if err != nil || !tc.RootCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("invalid PVE CA file")
		}
	}
	client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: tc},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Collector{client: client, endpoint: "https://" + u.Host + "/api2/json/cluster/resources", auth: "PVEAPIToken=" + cfg.TokenID + "=" + token}, nil
}

func (c *Collector) poll(ctx context.Context) Snapshot {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return Snapshot{Error: "invalid endpoint"}
	}
	req.Header.Set("Authorization", c.auth)
	resp, err := c.client.Do(req)
	if err != nil {
		return Snapshot{Error: "PVE connection or TLS failure"}
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return Snapshot{Error: fmt.Sprintf("PVE HTTP %d", resp.StatusCode)}
	}
	var result struct {
		Data []Resource `json:"data"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil || json.Unmarshal(raw, &result) != nil || result.Data == nil {
		return Snapshot{Error: "invalid PVE response"}
	}
	rows := []Resource{}
	for _, r := range result.Data {
		if r.Type != "node" && r.Type != "storage" && r.Type != "lxc" && r.Type != "qemu" || r.Template != 0 {
			continue
		}
		if r.Node == "" || len(r.Node) > 128 || len(r.Name) > 256 || len(r.Status) > 32 {
			return Snapshot{Error: "invalid PVE resource"}
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return Snapshot{Error: "no visible nodes or guests"}
	}
	return Snapshot{Resources: rows}
}
