package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fakeHTTPResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func newStubLoginBufferClient(fn rtFunc) *LoginBufferClient {
	c := NewLoginBufferClient(2 * time.Second)
	c.httpClient = &http.Client{Transport: fn}
	return c
}

func TestCredentialsMapConversions(t *testing.T) {
	creds := LoginBufferCredentials{
		OpenID: "oid", AccessToken: "at", RefreshToken: "rt",
		ExpiresAt: 123, ExpiresIn: 0, RefreshedAt: 1,
	}
	m := creds.ToMap()
	if m["openid"] != "oid" || m["logintype"] != "WX" || m["expires_in"] != int64(7200) {
		t.Fatalf("ToMap = %v", m)
	}
	ts, ok := m["refresh_refreshed_at"].(int64)
	if !ok || ts < time.Now().Unix()-5 {
		t.Fatalf("ToMap refreshed_at = %v", m["refresh_refreshed_at"])
	}
	back := CredentialsFromMap(m)
	if back.OpenID != "oid" || back.AccessToken != "at" || back.RefreshToken != "rt" || back.ExpiresAt != 123 || back.LoginType != "WX" {
		t.Fatalf("CredentialsFromMap = %+v", back)
	}
	empty := CredentialsFromMap(nil)
	if empty.LoginType != "WX" || empty.ExpiresIn != 7200 || empty.OpenID != "" {
		t.Fatalf("CredentialsFromMap(nil) = %+v", empty)
	}
}

func TestStringAndNumberHelpers(t *testing.T) {
	if got := stringSlicePath(map[string]any{"a": map[string]any{"b": []any{"x", 1, "y"}}}, "a", "b"); len(got) != 2 || got[0] != "x" || got[1] != "y" {
		t.Fatalf("stringSlicePath = %v", got)
	}
	if got := stringSlicePath(map[string]any{"a": 1}, "a", "b"); got != nil {
		t.Fatalf("stringSlicePath(non-map) = %v", got)
	}
	if got := stringSlicePath(map[string]any{"a": "not-array"}, "a"); got != nil {
		t.Fatalf("stringSlicePath(non-array) = %v", got)
	}
	if got := stringFromMap(nil, "k"); got != "" {
		t.Fatalf("stringFromMap(nil) = %q", got)
	}
	if got := stringFromMap(map[string]any{"k": 1}, "k"); got != "" {
		t.Fatalf("stringFromMap(non-string) = %q", got)
	}
	if got := stringFromMap(map[string]any{"k": "v"}, "k"); got != "v" {
		t.Fatalf("stringFromMap = %q", got)
	}
	if int64FromMap(nil, "k") != 0 {
		t.Fatal("int64FromMap(nil) != 0")
	}
	cases := []any{1, int64(2), float64(3), json.Number("4"), "bad"}
	wants := []int64{1, 2, 3, 4, 0}
	for i, c := range cases {
		if got := int64FromMap(map[string]any{"k": c}, "k"); got != wants[i] {
			t.Fatalf("int64FromMap(%T) = %d, want %d", c, got, wants[i])
		}
		if got := int64FromAny(c); got != wants[i] {
			t.Fatalf("int64FromAny(%T) = %d, want %d", c, got, wants[i])
		}
	}
	if int64FromAny(struct{}{}) != 0 {
		t.Fatal("int64FromAny(unknown) != 0")
	}
	if got := intFromAny(1); got != 1 {
		t.Fatalf("intFromAny(int) = %d", got)
	}
	if got := intFromAny(float64(7)); got != 7 {
		t.Fatalf("intFromAny(float64) = %d", got)
	}
	if got := intFromAny(json.Number("9")); got != 9 {
		t.Fatalf("intFromAny(json.Number) = %d", got)
	}
	if got := intFromAny(int64(4)); got != 4 {
		t.Fatalf("intFromAny(int64) = %d", got)
	}
	if got := intFromAny("x"); got != 0 {
		t.Fatalf("intFromAny(string) = %d", got)
	}
	if defaultString("", "def") != "def" || defaultString("x", "def") != "x" {
		t.Fatal("defaultString mismatch")
	}
	if defaultInt64(0, 12) != 12 || defaultInt64(3, 12) != 3 {
		t.Fatal("defaultInt64 mismatch")
	}
	if timestampMS() == "" || nonce4() == "" {
		t.Fatal("timestamp/nonce empty")
	}
	if len(sign("body", "n", "t", "k")) != 32 {
		t.Fatal("sign length != 32")
	}
}

func TestFetchLoginBufferHTTP(t *testing.T) {
	creds := LoginBufferCredentials{OpenID: "oid-1", AccessToken: "at-1", RefreshToken: "rt-1"}
	var gotPath, gotCookie, gotBusiness, gotSig, gotBody string
	c := newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		gotPath = r.URL.Path
		gotCookie = r.Header.Get("Cookie")
		gotBusiness = r.Header.Get("Ual-Access-Businessid")
		gotSig = r.Header.Get("Ual-Access-Signature")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		return fakeHTTPResponse(200, `{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":["buffer-abc"]}}}}`), nil
	})
	lb, err := c.FetchLoginBuffer(context.Background(), creds)
	if err != nil || lb != "buffer-abc" {
		t.Fatalf("FetchLoginBuffer = (%q, %v)", lb, err)
	}
	if gotPath != "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotBusiness != loginBusinessID || len(gotSig) != 32 || !strings.Contains(gotCookie, "openid=oid-1") || !strings.Contains(gotCookie, "accesstoken=at-1") || !strings.Contains(gotCookie, "refreshtoken=rt-1") {
		t.Fatalf("request headers = business %q sig %q cookie %q", gotBusiness, gotSig, gotCookie)
	}
	if !strings.Contains(gotBody, `"unionid"`) || !strings.Contains(gotBody, `"user_type"`) {
		t.Fatalf("request body = %q", gotBody)
	}

	// Business rejection, empty buffer, transport error, HTTP error and bad JSON.
	for name, do := range map[string]rtFunc{
		"rejected": func(*http.Request) (*http.Response, error) {
			return fakeHTTPResponse(200, `{"code":42007,"msg":"expired"}`), nil
		},
		"empty": func(*http.Request) (*http.Response, error) {
			return fakeHTTPResponse(200, `{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":[]}}}}`), nil
		},
		"transport": func(*http.Request) (*http.Response, error) {
			return nil, errors.New("dial failed")
		},
		"http status": func(*http.Request) (*http.Response, error) {
			return fakeHTTPResponse(500, "server error"), nil
		},
		"bad json": func(*http.Request) (*http.Response, error) {
			return fakeHTTPResponse(200, "not-json"), nil
		},
	} {
		c := newStubLoginBufferClient(do)
		if _, err := c.FetchLoginBuffer(context.Background(), creds); err == nil {
			t.Fatalf("FetchLoginBuffer(%s) = nil error, want error", name)
		} else if name == "rejected" && !errors.Is(err, ErrAuthRejected) {
			t.Fatalf("FetchLoginBuffer(rejected) err = %v, want ErrAuthRejected", err)
		}
	}
}

func TestRefreshCredentialsFlows(t *testing.T) {
	creds := LoginBufferCredentials{OpenID: "oid", AccessToken: "at", RefreshToken: "rt", LoginType: "WX"}

	// Missing refresh token fails locally with ErrAuthRejected.
	c := newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected HTTP call without refresh token")
		return nil, nil
	})
	if _, err := c.RefreshCredentials(context.Background(), LoginBufferCredentials{OpenID: "oid"}); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("RefreshCredentials(no refresh token) err = %v", err)
	}

	// Happy path.
	var paths []string
	c = newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		paths = append(paths, r.URL.Path)
		return fakeHTTPResponse(200, `{"code":0,"user_info":{"open_id":"oid","access_token":"new-at","refresh_token":"new-rt","expires_in":3600}}`), nil
	})
	got, err := c.RefreshCredentials(context.Background(), creds)
	if err != nil {
		t.Fatalf("RefreshCredentials: %v", err)
	}
	if got.AccessToken != "new-at" || got.RefreshToken != "new-rt" || got.ExpiresIn != 3600 || got.ExpiresAt < time.Now().Unix() {
		t.Fatalf("RefreshCredentials = %+v", got)
	}
	if len(paths) != 1 || paths[0] != "/pc_yyb_auth/pcyyb_refresh_token_auth" {
		t.Fatalf("paths = %v", paths)
	}

	// Refresh token omitted in response keeps the old one; expires_in default.
	c = newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
		return fakeHTTPResponse(200, `{"code":0,"user_info":{"access_token":"only-at"}}`), nil
	})
	got, err = c.RefreshCredentials(context.Background(), creds)
	if err != nil || got.RefreshToken != "rt" || got.ExpiresIn != 7200 {
		t.Fatalf("RefreshCredentials(partial) = (%+v, %v)", got, err)
	}

	// Rejection: typed error, still ErrAuthRejected.
	c = newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
		return fakeHTTPResponse(200, `{"code":42007,"msg":"dead"}`), nil
	})
	_, err = c.RefreshCredentials(context.Background(), creds)
	var rej *RefreshRejectedError
	if !errors.As(err, &rej) || rej.Code != 42007 || !errors.Is(err, ErrAuthRejected) || !strings.Contains(err.Error(), "42007") {
		t.Fatalf("RefreshCredentials(rejected) err = %v", err)
	}
	if !rej.Is(ErrAuthRejected) || rej.Is(errors.New("other")) {
		t.Fatal("RefreshRejectedError.Is mismatch")
	}

	// -109 wrapper falls back to check_login; success returns checked creds.
	var seenBusiness []string
	c = newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		seenBusiness = append(seenBusiness, r.Header.Get("Ual-Access-Businessid"))
		if strings.Contains(r.URL.Path, "refresh_token") {
			return fakeHTTPResponse(200, `{"code":-109,"msg":"wrapper"}`), nil
		}
		return fakeHTTPResponse(200, `{"code":0,"user_info":{"open_id":"oid","access_token":"checked-at"}}`), nil
	})
	got, err = c.RefreshCredentials(context.Background(), creds)
	if err != nil || got.AccessToken != "checked-at" {
		t.Fatalf("RefreshCredentials(-109 -> check ok) = (%+v, %v)", got, err)
	}
	if len(seenBusiness) != 2 || seenBusiness[1] != "pc_yyb" {
		t.Fatalf("check_login business ids = %v", seenBusiness)
	}

	// -109 then check_login rejects → ErrAuthRejected.
	c = newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "refresh_token") {
			return fakeHTTPResponse(200, `{"code":-109,"msg":"wrapper"}`), nil
		}
		return fakeHTTPResponse(200, `{"code":-1,"msg":"dead"}`), nil
	})
	if _, err := c.RefreshCredentials(context.Background(), creds); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("RefreshCredentials(-109 -> check rejected) err = %v", err)
	}

	// -109 then check_login transport error → not classified as auth rejection.
	c = newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "refresh_token") {
			return fakeHTTPResponse(200, `{"code":-109,"msg":"wrapper"}`), nil
		}
		return nil, errors.New("network down")
	})
	if _, err := c.RefreshCredentials(context.Background(), creds); err == nil || errors.Is(err, ErrAuthRejected) {
		t.Fatalf("RefreshCredentials(-109 -> check transport) err = %v, want non-auth error", err)
	}

	// Response validation errors.
	for name, body := range map[string]string{
		"missing user_info": `{"code":0}`,
		"account mismatch":  `{"code":0,"user_info":{"open_id":"other","access_token":"at"}}`,
		"missing token":     `{"code":0,"user_info":{"open_id":"oid"}}`,
	} {
		c = newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
			return fakeHTTPResponse(200, body), nil
		})
		if _, err := c.RefreshCredentials(context.Background(), creds); err == nil {
			t.Fatalf("RefreshCredentials(%s) = nil error", name)
		}
	}
}

func TestRefreshLoginBufferAndFetchUserInfo(t *testing.T) {
	creds := LoginBufferCredentials{OpenID: "oid", AccessToken: "at", RefreshToken: "rt"}
	c := newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "refresh_token") {
			return fakeHTTPResponse(200, `{"code":0,"user_info":{"open_id":"oid","access_token":"new-at"}}`), nil
		}
		if strings.Contains(r.URL.Path, "login_buffer") {
			return fakeHTTPResponse(200, `{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":["fresh-buf"]}}}}`), nil
		}
		return fakeHTTPResponse(200, `{"nick_name":"nick","head_img_url":"http://example/a.jpg"}`), nil
	})
	res, err := c.RefreshLoginBuffer(context.Background(), creds)
	if err != nil || !res.Refreshed || res.LoginBuffer != "fresh-buf" || res.Credentials.AccessToken != "new-at" {
		t.Fatalf("RefreshLoginBuffer = (%+v, %v)", res, err)
	}

	// Refresh failure short-circuits before fetching the buffer.
	c = newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
		return fakeHTTPResponse(200, `{"code":42007,"msg":"dead"}`), nil
	})
	if _, err := c.RefreshLoginBuffer(context.Background(), creds); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("RefreshLoginBuffer(refresh rejected) err = %v", err)
	}

	// FetchLoginBuffer failure after refresh.
	c = newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "refresh_token") {
			return fakeHTTPResponse(200, `{"code":0,"user_info":{"open_id":"oid","access_token":"new-at"}}`), nil
		}
		return fakeHTTPResponse(200, `{"code":5,"msg":"nope"}`), nil
	})
	if _, err := c.RefreshLoginBuffer(context.Background(), creds); err == nil {
		t.Fatal("RefreshLoginBuffer(buffer rejected) = nil error")
	}

	// FetchUserInfo happy path + error path.
	c = newStubLoginBufferClient(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.Header.Get("Ual-Access-Access-Token") != "at" {
			return fakeHTTPResponse(400, "bad request"), nil
		}
		return fakeHTTPResponse(200, `{"nick_name":"nick"}`), nil
	})
	info, err := c.FetchUserInfo(context.Background(), creds)
	if err != nil || info["nick_name"] != "nick" {
		t.Fatalf("FetchUserInfo = (%v, %v)", info, err)
	}
	c = newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("offline")
	})
	if _, err := c.FetchUserInfo(context.Background(), creds); err == nil {
		t.Fatal("FetchUserInfo(transport error) = nil error")
	}
}

func TestRequestJSONResponseLimit(t *testing.T) {
	big := `{"code":0,"pad":"` + strings.Repeat("x", maxOAuthResponseBytes+10) + `"}`
	c := newStubLoginBufferClient(func(*http.Request) (*http.Response, error) {
		return fakeHTTPResponse(200, big), nil
	})
	if _, err := c.FetchUserInfo(context.Background(), LoginBufferCredentials{}); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("FetchUserInfo(oversized) err = %v, want size limit error", err)
	}
	_ = fmt.Sprint()
}
