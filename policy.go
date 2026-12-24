package main

// 許可・拒否リストの読み込み（gate Worker の GET /v1/policy）と、判定ロジック。

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ---- ポリシー ----

type entry struct {
	prefix  netip.Prefix
	expires time.Time // ゼロ値 = 無期限
}

func (e entry) active(now time.Time) bool {
	return e.expires.IsZero() || now.Before(e.expires)
}

type Policy struct {
	allow []entry
	deny  []entry
}

func matches(list []entry, a netip.Addr, now time.Time) bool {
	for _, e := range list {
		if e.active(now) && e.prefix.Contains(a) {
			return true
		}
	}
	return false
}

type Decision struct {
	Allowed bool
	Reason  string
}

// decide: ポリシー未読み込み → 不正なCFヘッダー → 拒否リスト（優先）→ 許可リスト の順。
func decide(p *Policy, ip netip.Addr, ok bool, now time.Time) Decision {
	switch {
	case p == nil:
		return Decision{false, "policy_not_loaded"}
	case !ok:
		return Decision{false, "no_valid_cf_ip"}
	case matches(p.deny, ip, now):
		return Decision{false, "denylist"}
	case matches(p.allow, ip, now):
		return Decision{true, "allowlist"}
	default:
		return Decision{false, "not_in_allowlist"}
	}
}

// ParsePrefix は、DBの cidr / inet のテキストを正規化する（単体IP、IPv4-mapped も受け付ける）。
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return netip.Prefix{}, err
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// 許可リストの安全網: DB側の仕様（IPv4は/32、IPv6は/64、手動でも/24・/48より狭い）より
// ずっと緩い下限。これより広い許可は、誤りとみなして無視する。
func acceptAllow(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() >= 16
	}
	return p.Bits() >= 32
}

// ---- 取得元（gate Worker）----

// PolicyConfig: GATE_POLICY_URL / GATE_POLICY_APP / GATE_POLICY_KEY
type PolicyConfig struct{ URL, App, Key string }

const (
	policyMaxBody = 4 << 20
	// SHA-256("")。GET なので本文はない
	emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

func (c PolicyConfig) validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("GATE_POLICY_URL は https の URL にしてください")
	}
	if c.App == "" || len(c.Key) < 32 {
		return errors.New("GATE_POLICY_APP と GATE_POLICY_KEY（32 文字以上）が必要です")
	}
	return nil
}

// signPolicy は、Worker の src/policy.ts と同じ形にすること。
func signPolicy(key, app, host, ts, nonce, method, path string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(strings.Join([]string{"gate-policy-v1", app, host, ts, nonce, method, path, emptySHA256}, "\n")))
	return hex.EncodeToString(m.Sum(nil))
}

type wireEntry struct {
	CIDR    string `json:"cidr"`
	Expires *int64 `json:"expires"` // Unix 秒。null は無期限
}

func toEntries(list []wireEntry, isAllow bool) ([]entry, error) {
	out := make([]entry, 0, len(list))
	for _, w := range list {
		p, err := ParsePrefix(w.CIDR)
		if err != nil {
			if !isAllow {
				// 拒否を読み飛ばすと通してしまうので、全体を失敗にする
				return nil, fmt.Errorf("bad deny cidr %q", w.CIDR)
			}
			log.Printf("GATE_POLICY_BAD_CIDR value=%q", w.CIDR)
			continue
		}
		if isAllow && !acceptAllow(p) {
			log.Printf("GATE_POLICY_IGNORED reason=allow_too_broad value=%q", p.String())
			continue
		}
		e := entry{prefix: p}
		if w.Expires != nil {
			e.expires = time.Unix(*w.Expires, 0)
		}
		out = append(out, e)
	}
	return out, nil
}

// loadPolicy は、1 回分を取得する。空のリストは正しい結果（全員拒否）。
// allow / deny の項目がない応答は、失敗にする。
func loadPolicy(ctx context.Context, client *http.Client, c PolicyConfig) (*Policy, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(raw)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("X-Gate-App", c.App)
	req.Header.Set("X-Gate-Timestamp", ts)
	req.Header.Set("X-Gate-Nonce", nonce)
	req.Header.Set("X-Gate-Signature",
		signPolicy(c.Key, c.App, req.URL.Hostname(), ts, nonce, http.MethodGet, req.URL.RequestURI()))

	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status=%d", res.StatusCode)
	}
	var body struct {
		Allow *[]wireEntry `json:"allow"`
		Deny  *[]wireEntry `json:"deny"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, policyMaxBody)).Decode(&body); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if body.Allow == nil || body.Deny == nil {
		return nil, errors.New("allow / deny がありません")
	}
	allow, err := toEntries(*body.Allow, true)
	if err != nil {
		return nil, err
	}
	deny, err := toEntries(*body.Deny, false)
	if err != nil {
		return nil, err
	}
	return &Policy{allow: allow, deny: deny}, nil
}

// ---- ストアと定期読み込み ----

type Store struct {
	p atomic.Pointer[Policy] // 最初の読み込みに成功するまで nil
}

func (s *Store) Get() *Policy { return s.p.Load() }

type throttle struct{ last time.Time }

func (t *throttle) ok(every time.Duration, now time.Time) bool {
	if t.last.IsZero() || now.Sub(t.last) >= every {
		t.last = now
		return true
	}
	return false
}

func fmtAge(p *float64) string {
	if p == nil {
		return "null"
	}
	return fmt.Sprintf("%.0f", *p)
}

// Run は interval ごとに取得し、成功したらポリシーを差し替える。
// 失敗したら、前回の値のまま動く（期限は、判定のたびにメモリ上で確認される）。
func (s *Store) Run(ctx context.Context, c PolicyConfig, interval time.Duration) {
	var (
		lastOK               time.Time
		lastAllow, lastDeny  = -1, -1
		failT, loadT, staleT throttle
	)
	client := &http.Client{
		Timeout: 10 * time.Second,
		// 署名ヘッダーを別の場所へ送らない
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t := time.NewTicker(interval)
	defer t.Stop()

	for {
		p, err := loadPolicy(ctx, client, c)
		now := time.Now()
		if err != nil {
			if failT.ok(5*time.Minute, now) {
				log.Printf("GATE_POLICY_LOAD_FAILED err=%v", err)
			}
		} else {
			s.p.Store(p)
			lastOK = now
			if len(p.allow) != lastAllow || len(p.deny) != lastDeny || loadT.ok(10*time.Minute, now) {
				log.Printf("GATE_POLICY_LOADED allow=%d deny=%d", len(p.allow), len(p.deny))
				lastAllow, lastDeny = len(p.allow), len(p.deny)
			}
		}
		if !lastOK.IsZero() && now.Sub(lastOK) > 10*time.Minute && staleT.ok(5*time.Minute, now) {
			log.Printf("GATE_POLICY_STALE age_s=%d", int(now.Sub(lastOK).Seconds()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
