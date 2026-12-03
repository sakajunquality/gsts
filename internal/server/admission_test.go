package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sakajunquality/gsts/internal/config"
	"github.com/sakajunquality/gsts/internal/policy"
)

func TestAdmissionBoundsAndRefill(t *testing.T) {
	a := &admission{}
	c := config.Config{MaxConcurrent: 1, ExchangeRate: 60, ExchangeBurst: 2}
	now := time.Unix(100, 0)
	release, _ := a.acquire(c, now)
	if release == nil {
		t.Fatal("initial admission")
	}
	if r, retry := a.acquire(c, now); r != nil || retry != 1 {
		t.Fatal("concurrency bound")
	}
	release()
	release() // release is idempotent
	r, _ := a.acquire(c, now)
	if r == nil {
		t.Fatal("concurrency rejection consumed budget")
	}
	r()
	if r, retry := a.acquire(c, now); r != nil || retry != 1 {
		t.Fatal("burst bound")
	}
	r, _ = a.acquire(c, now.Add(time.Second))
	if r == nil {
		t.Fatal("refill")
	}
	r()
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if r, _ := a.acquire(c, now.Add(2*time.Second)); r != nil {
				r()
			}
		})
	}
	wg.Wait()
	if a.active != 0 || a.tokens < 0 {
		t.Fatal("admission leak")
	}
}

type verifierFunc func(context.Context, string) (jwt.MapClaims, error)

func (v verifierFunc) Verify(ctx context.Context, token string) (jwt.MapClaims, error) {
	return v(ctx, token)
}

type neverSigner struct{ t *testing.T }

func (n neverSigner) Token(context.Context) (string, error) {
	n.t.Error("unexpected signing")
	return "", errors.New("must not sign")
}

func TestAudienceDenialBeforeUpstream(t *testing.T) {
	s, g, _ := fixture()
	s.Signer = neverSigner{t}
	s.Verifier = verifierStub{aud: "https://other-service.example"}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/token", strings.NewReader(`{"scope":"org/repo","identity":"deploy"}`))
	r.Header.Set("Authorization", "Bearer signed-elsewhere")
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 || len(g.events) != 0 || !strings.Contains(w.Body.String(), "audience_not_allowed") {
		t.Fatal(w.Code, g.events, w.Body.String())
	}
}

func TestAudienceAllowlistIntersection(t *testing.T) {
	c := config.Config{Identifier: "service", AllowedAudiences: []string{"service", "custom"}}
	for _, audience := range []any{"custom", []any{"service", "other"}, []string{"service", "other"}} {
		original := jwt.MapClaims{"aud": audience}
		claims, ok := admittedClaims(original, c)
		if !ok {
			t.Fatal("explicit audience refused")
		}
		if err := (&policy.Policy{Audience: "other"}).Evaluate(claims, "service"); err == nil {
			t.Fatal("unlisted audience reached policy")
		}
	}
	for _, audience := range []any{"other", "", []any{""}, []any{"service", 123}, nil} {
		if _, ok := admittedClaims(jwt.MapClaims{"aud": audience}, c); ok {
			t.Fatal("invalid audience admitted", audience)
		}
	}
}

func TestInvalidCredentialsDoNotSpendExchangeBudget(t *testing.T) {
	s, _, _ := fixture()
	s.Config.ExchangeBurst = 1
	valid := s.Verifier
	s.Verifier = verifierFunc(func(context.Context, string) (jwt.MapClaims, error) { return nil, errors.New("denied") })
	for range 5 {
		if w := exchangeOnce(s, "forged"); w.Code != 401 {
			t.Fatal(w.Code, w.Body)
		}
	}
	s.Verifier = verifierStub{aud: "https://other-service.example"}
	if w := exchangeOnce(s, "other-audience"); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	s.Verifier = valid
	if w := exchangeOnce(s, "genuine"); w.Code != 200 {
		t.Fatal("unauthenticated attempts spent the budget", w.Code, w.Body)
	}
}

func TestLimitRejectsBeforeUpstreamAndKeepsTokenUsable(t *testing.T) {
	s, g, _ := fixture()
	s.Config.ExchangeBurst = 1
	if w := exchangeOnce(s, "first"); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	calls := len(g.events)
	s.Signer = neverSigner{t}
	w := exchangeOnce(s, "second")
	if w.Code != 429 || reasonOf(w) != "overloaded" || w.Header().Get("Retry-After") == "" || len(g.events) != calls {
		t.Fatal(w.Code, w.Body, w.Header(), g.events)
	}
	// A replayed token is refused without spending budget or reaching GitHub.
	if w := exchangeOnce(s, "first"); w.Code != 403 || reasonOf(w) != "token_replayed" {
		t.Fatal(w.Code, w.Body)
	}
	// The refused token was not consumed: it works once budget is available.
	s.Signer = signerStub{}
	s.admission.tokens = 1
	if w := exchangeOnce(s, "second"); w.Code != 200 {
		t.Fatal("admission refusal consumed the ID token", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/live", nil))
	if w.Code != 200 {
		t.Fatal("liveness rate limited")
	}
}

func TestOutOfOrderAdmissionDoesNotRefillTwice(t *testing.T) {
	a := &admission{}
	c := config.Config{MaxConcurrent: 10, ExchangeRate: 60, ExchangeBurst: 1}
	start := time.Unix(100, 0)
	r, _ := a.acquire(c, start)
	r()
	r, _ = a.acquire(c, start.Add(time.Minute))
	r()
	if r, _ := a.acquire(c, start); r != nil {
		r()
		t.Fatal("past arrival admitted")
	}
	if r, _ := a.acquire(c, start.Add(time.Minute)); r != nil {
		r()
		t.Fatal("time counted twice")
	}
}
