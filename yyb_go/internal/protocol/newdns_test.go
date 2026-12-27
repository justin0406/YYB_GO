package protocol

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func TestParseDomainListAndServers(t *testing.T) {
	obj := map[string]any{
		"dns": map[string]any{
			"retcode": float64(0),
			"domainlist": []any{
				map[string]any{
					"name":    "longcloud.weixin.com",
					"timeout": float64(30),
					"iplist":  []any{map[string]any{"ip": "1.2.3.4"}, map[string]any{"ip": "not-ip"}, "junk"},
					"protocollist": []any{
						map[string]any{"name": "mmtlsovertcp", "portlist": []any{float64(8080), float64(80), "bad"}},
						"junk",
						map[string]any{"name": "", "portlist": []any{float64(1)}},
					},
				},
				map[string]any{
					"name":   "shortcloud.weixin.com",
					"iplist": []any{map[string]any{"ip": "5.6.7.8"}},
					"protocollist": []any{
						map[string]any{"name": "http", "portlist": []any{float64(80), float64(80), float64(8080)}},
					},
				},
				map[string]any{"name": ""},
				"junk",
			},
		},
	}
	parsed, err := parseDomainList(obj)
	if err != nil {
		t.Fatalf("parseDomainList: %v", err)
	}
	long := serversFor(parsed, "longcloud.weixin.com", protoMMTLS)
	if len(long) != 2 || long[0].IP != "1.2.3.4" || long[0].Port != 8080 || long[1].Port != 80 {
		t.Fatalf("serversFor(longlink) = %+v", long)
	}
	if got := serversFor(parsed, "missing", protoMMTLS); got != nil {
		t.Fatalf("serversFor(missing) = %v", got)
	}
	short := serversFor(parsed, "shortcloud.weixin.com", "http")
	if len(short) != 3 || short[0].IP != "5.6.7.8" || short[0].Port != 80 || short[2].Port != 8080 {
		t.Fatalf("serversFor(shortlink) = %+v", short)
	}

	if _, err := parseDomainList(map[string]any{}); err == nil {
		t.Fatal("parseDomainList(missing dns) = nil error")
	}
	if _, err := parseDomainList(map[string]any{"dns": map[string]any{"retcode": float64(1)}}); err == nil {
		t.Fatal("parseDomainList(retcode!=0) = nil error")
	}
	if _, err := parseDomainList(map[string]any{"dns": map[string]any{"retcode": "bad"}}); err == nil {
		t.Fatal("parseDomainList(missing domainlist) = nil error")
	}
}

func TestOrderLonglinkTargets(t *testing.T) {
	targets := []Target{
		{IP: "9.9.9.9", Port: 443},
		{IP: "2.2.2.2", Port: 80},
		{IP: "3.3.3.3", Port: 8080},
		{IP: "2.2.2.2", Port: 443}, // same IP deduped after first port match
		{IP: "1.1.1.1", Port: 5000},
		{IP: "4.4.4.4", Port: 9999},
	}
	got := orderLonglinkTargets(targets, 3)
	if len(got) != 3 || got[0].IP != "1.1.1.1" || got[0].Port != 5000 || got[1].Port != 80 || got[2].Port != 8080 {
		t.Fatalf("orderLonglinkTargets(max=3) = %+v", got)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].IP > got[i].IP {
			t.Fatalf("result not IP sorted: %+v", got)
		}
	}
	all := orderLonglinkTargets(targets, 0)
	if len(all) != 4 {
		t.Fatalf("orderLonglinkTargets(all) = %+v", all)
	}
	// No preferred ports -> preserve input order then stable sort by IP.
	fallback := orderLonglinkTargets([]Target{{IP: "9.9.9.9", Port: 1}, {IP: "1.1.1.1", Port: 2}}, 0)
	if len(fallback) != 2 || fallback[0].IP != "1.1.1.1" {
		t.Fatalf("orderLonglinkTargets(fallback) = %+v", fallback)
	}
	if got := orderLonglinkTargets(nil, 3); len(got) != 0 {
		t.Fatalf("orderLonglinkTargets(nil) = %+v", got)
	}
}

func TestSplitHTTPAndBody(t *testing.T) {
	raw := []byte("HTTP/1.0 200 OK\r\nX: y\r\n\r\nhello")
	head, body := splitHTTP(raw)
	if head != "HTTP/1.0 200 OK\r\nX: y" || string(body) != "hello" {
		t.Fatalf("splitHTTP = (%q, %q)", head, body)
	}
	if got := httpBody(raw); string(got) != "hello" {
		t.Fatalf("httpBody = %q", got)
	}
	if head, body := splitHTTP([]byte("no-separator")); head != "" || string(body) != "no-separator" {
		t.Fatalf("splitHTTP(no sep) = (%q, %q)", head, body)
	}
	if got := httpBody([]byte("no-separator")); string(got) != "no-separator" {
		t.Fatalf("httpBody(no sep) = %q", got)
	}
}

func TestDNSCacheConsumers(t *testing.T) {
	key := "0|Windows"
	dnsCache.Lock()
	old, hadOld := dnsCache.entries[key]
	dnsCache.Unlock()
	restore := func() {
		dnsCache.Lock()
		if hadOld {
			dnsCache.entries[key] = old
		} else {
			delete(dnsCache.entries, key)
		}
		dnsCache.Unlock()
	}
	defer restore()

	seed := func(parsed map[string]dnsDomain) {
		dnsCache.Lock()
		dnsCache.entries[key] = dnsCacheEntry{ExpiresAt: time.Now().Add(time.Minute), Parsed: parsed}
		dnsCache.Unlock()
	}
	ctx := context.Background()

	// Cache hit returns parsed data without any network call.
	seed(map[string]dnsDomain{
		longlinkDomain:  {IPs: []string{"8.8.8.8"}, Protocols: map[string][]int{protoMMTLS: {8080}}},
		shortlinkDomain: {IPs: []string{"7.7.7.7", "7.7.7.8"}, Protocols: map[string][]int{"http": {80, 8080}}},
	})
	parsed, err := getDNSParsed(ctx, time.Second, time.Minute, false)
	if err != nil || len(parsed) != 2 {
		t.Fatalf("getDNSParsed(cache) = (%v, %v)", parsed, err)
	}
	long, err := getLonglinkTargets(ctx, time.Second, time.Minute)
	if err != nil || len(long) != 1 || long[0].IP != "8.8.8.8" || long[0].Port != 8080 {
		t.Fatalf("getLonglinkTargets(cache) = (%+v, %v)", long, err)
	}
	short := getShortlinkTargets(ctx, time.Second, time.Minute)
	want := []Target{{IP: "7.7.7.7", Port: 80}, {IP: "7.7.7.8", Port: 80}}
	if !reflect.DeepEqual(short, want) {
		t.Fatalf("getShortlinkTargets(cache) = %+v, want %+v", short, want)
	}

	// Missing shortlink entries fall back to the baked-in address.
	seed(map[string]dnsDomain{"other": {IPs: []string{"1.1.1.1"}}})
	short = getShortlinkTargets(ctx, time.Second, time.Minute)
	if len(short) != 1 || short[0].IP != "120.241.131.173" || short[0].Port != 80 {
		t.Fatalf("getShortlinkTargets(fallback) = %+v", short)
	}
}
