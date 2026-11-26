// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package acme

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// TestLinkHeaderT122RFC8288Matrix is the regression matrix for the
// RFC 8288 compliant Link header parser. It covers the wire shapes
// produced by reverse proxies that combine repeated Link field lines
// into a single comma-separated field value.
func TestLinkHeaderT122RFC8288Matrix(t *testing.T) {
	tests := []struct {
		name string
		h    http.Header
		rel  string
		want []string // nil asserts the no-match return stays nil
	}{
		{
			name: "merged multiple links in one field value",
			h: http.Header{"Link": {
				`<https://example.com/crt/2>;rel="alternate", <https://example.com/crt/3>; rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/crt/2", "https://example.com/crt/3"},
		},
		{
			name: "merged links with mixed relations keep only matches and order",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="alternate", <https://example.com/2>; rel="index", <https://example.com/3>; rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/1", "https://example.com/3"},
		},
		{
			name: "target containing semicolons is preserved verbatim",
			h: http.Header{"Link": {
				`<https://example.com/crt/2;matrix=a;b>; rel="alternate"`,
				`<https://example.com/dl?x=1;y=2>;rel=alternate`,
			}},
			rel: "alternate",
			want: []string{
				"https://example.com/crt/2;matrix=a;b",
				"https://example.com/dl?x=1;y=2",
			},
		},
		{
			name: "semicolon target survives merged field value",
			h: http.Header{"Link": {
				`<https://example.com/a;x=1>;rel=alternate, <https://example.com/b;y=2>;rel=alternate`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/a;x=1", "https://example.com/b;y=2"},
		},
		{
			name: "target containing comma is preserved verbatim",
			h: http.Header{"Link": {
				`<https://example.com/crt/2,name>; rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/crt/2,name"},
		},
		{
			name: "comma target is not mistaken for field-value separator",
			h: http.Header{"Link": {
				`<https://example.com/a,b>;rel=alternate, <https://example.com/c>;rel=alternate`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/a,b", "https://example.com/c"},
		},
		{
			name: "commas and semicolons inside quoted strings do not delimit",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="alternate"; title="a,b;c"`,
				`<https://example.com/2>; title="p;q,r"; rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/1", "https://example.com/2"},
		},
		{
			name: "rel-like text inside quoted string is not a parameter",
			h: http.Header{"Link": {
				`<https://example.com/decoy>; title="x; rel=alternate"`,
			}},
			rel:  "alternate",
			want: nil,
		},
		{
			name: "link-looking text inside quoted string never leaks as target",
			h: http.Header{"Link": {
				`<https://example.com/real>; rel="index"; title="x, <https://example.com/evil>; rel=alternate"`,
			}},
			rel:  "alternate",
			want: nil,
		},
		{
			name: "escaped quotes and delimiters inside quoted string are handled",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="alternate"; title="a \"x;y,z\" b"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/1"},
		},
		{
			name: "quoted-pair escapes are decoded before rel matching",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="alter\nate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/1"},
		},
		{
			name: "parameter name is case insensitive",
			h: http.Header{"Link": {
				`<https://example.com/1>; REL="alternate"`,
				`<https://example.com/2>; Rel="alternate"`,
				`<https://example.com/3>; rEl="alternate"`,
			}},
			rel: "alternate",
			want: []string{
				"https://example.com/1",
				"https://example.com/2",
				"https://example.com/3",
			},
		},
		{
			name: "OWS around equals sign does not affect recognition",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel = "alternate"`,
				`<https://example.com/2>; rel= "alternate"`,
				`<https://example.com/3>; rel ="alternate"`,
				"<https://example.com/4>;\trel\t=\t\"alternate\"",
				`<https://example.com/5>; REL = alternate`,
			}},
			rel: "alternate",
			want: []string{
				"https://example.com/1",
				"https://example.com/2",
				"https://example.com/3",
				"https://example.com/4",
				"https://example.com/5",
			},
		},
		{
			name: "OWS around semicolons is insignificant",
			h: http.Header{"Link": {
				`   <https://example.com/1>   ;   rel="alternate"   ;   foo=bar   `,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/1"},
		},
		{
			name: "multiple relation words each match independently",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="alternate canonical"`,
				`<https://example.com/2>; rel="prev alternate next"`,
				`<https://example.com/3>; rel="alternate"`,
			}},
			rel: "alternate",
			want: []string{
				"https://example.com/1",
				"https://example.com/2",
				"https://example.com/3",
			},
		},
		{
			name: "each relation word matches on its own",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="alternate canonical"`,
			}},
			rel:  "canonical",
			want: []string{"https://example.com/1"},
		},
		{
			name: "repeated whitespace between relation words is fine",
			h: http.Header{"Link": {
				"<https://example.com/1>; rel=\"alternate  \t canonical\"",
			}},
			rel:  "canonical",
			want: []string{"https://example.com/1"},
		},
		{
			name: "unquoted whitespace separated rel words are recognised",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel=alternate canonical`,
			}},
			rel:  "canonical",
			want: []string{"https://example.com/1"},
		},
		{
			name: "registered relation type matches case insensitively",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="Alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/1"},
		},
		{
			name: "realistic merged ACME alternate chain header",
			h: http.Header{"Link": {
				`<https://acme.example/acme/cert/mK9x/2>;rel="alternate", <https://acme.example/acme/cert/mK9x/3>;rel="alternate",<https://acme.example/acme/directory>;rel="index"`,
			}},
			rel: "alternate",
			want: []string{
				"https://acme.example/acme/cert/mK9x/2",
				"https://acme.example/acme/cert/mK9x/3",
			},
		},
		{
			name: "duplicate targets are returned and not merged",
			h: http.Header{"Link": {
				`<dup>;rel="alternate"`,
				`<dup>;rel="alternate", <dup>;rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"dup", "dup", "dup"},
		},
		{
			name: "cross field lines keep appearance order with merged values",
			h: http.Header{"Link": {
				`<a1>;rel="alternate"`,
				`<a2>;rel="alternate", <a3>;rel="alternate"`,
				`<a4>;rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"a1", "a2", "a3", "a4"},
		},
		{
			name: "good and bad entries coexist in one merged value",
			h: http.Header{"Link": {
				`<https://example.com/g1>;rel="alternate", this-is-not-a-link, <https://example.com/g2>;rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/g1", "https://example.com/g2"},
		},
		{
			name: "stray rel without target does not attach to previous link",
			h: http.Header{"Link": {
				`<https://example.com/g1>;rel="alternate", ;rel="alternate", <https://example.com/g2>;rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/g1", "https://example.com/g2"},
		},
		{
			name: "unclosed bracket entry recovers at a following bracket",
			h: http.Header{"Link": {
				`<broken-no-close, <https://example.com/g1>;rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/g1"},
		},
		{
			name: "malformed field line does not affect other field lines",
			h: http.Header{"Link": {
				`<broken; rel="alternate"`,
				`not-a-link-either`,
				`<https://example.com/g1>;rel="alternate"`,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/g1"},
		},
		{
			name: "empty and comma-only values yield nil",
			h: http.Header{"Link": {
				``,
				`,`,
				`   `,
			}},
			rel:  "alternate",
			want: nil,
		},
		{
			name: "empty list elements around a good entry are ignored",
			h: http.Header{"Link": {
				` , , <https://example.com/g1>;rel="alternate" , `,
			}},
			rel:  "alternate",
			want: []string{"https://example.com/g1"},
		},
		{
			name: "trailing and empty parameter segments are tolerated",
			h: http.Header{"Link": {
				`<https://example.com/1>;rel="alternate";`,
				`<https://example.com/2>;;rel="alternate"`,
				`<https://example.com/3>; ; rel="alternate" ; `,
			}},
			rel: "alternate",
			want: []string{
				"https://example.com/1",
				"https://example.com/2",
				"https://example.com/3",
			},
		},
		{
			name: "no matching relation yields nil even with links present",
			h: http.Header{"Link": {
				`<https://example.com/1>; rel="index"`,
				`<https://example.com/2>; rel=""`,
			}},
			rel:  "alternate",
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := linkHeader(tt.h, tt.rel)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("linkHeader(%q) = %#v; want %#v", tt.rel, got, tt.want)
			}
		})
	}
}

// TestListCertAlternatesT122MergingProxy is an offline end-to-end probe
// of the deployment shape behind the silent failures: a reverse proxy
// combines the CA's repeated Link field lines into one comma-separated
// field value. The whole fixture runs against loopback httptest servers;
// no external CA is contacted.
func TestListCertAlternatesT122MergingProxy(t *testing.T) {
	ca := newACMEServer()
	ca.handle("/crt-merged", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		// Exotic-but-legal targets and parameter forms.
		w.Header().Add("Link", `<https://example.com/crt/2;p=1>; rel="alternate"`)
		w.Header().Add("Link", `<https://example.com/crt/3,x>;rel=alternate`)
		w.Header().Add("Link", `<https://example.com/crt/4>; REL = "alternate"`)
		w.Header().Add("Link", `<https://example.com/crt/5>; rel="alternate multi"`)
		w.Header().Add("Link", `<https://example.com/index>; rel="index"`)
		w.Header().Add("Link", `this-is-not-a-link`)
	})
	ca.start()
	defer ca.close()

	target, err := url.Parse(ca.ts.URL)
	if err != nil {
		t.Fatalf("parse CA test server URL: %v", err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	// Simulate a header-merging reverse proxy: coalesce all Link field
	// lines into a single #link-value, exactly as RFC 7230 allows.
	rp.ModifyResponse = func(resp *http.Response) error {
		if vs := resp.Header.Values("Link"); len(vs) > 0 {
			resp.Header.Set("Link", strings.Join(vs, ", "))
		}
		return nil
	}
	proxy := httptest.NewServer(rp)
	defer proxy.Close()

	cl := &Client{Key: testKeyEC, DirectoryURL: proxy.URL + "/"}
	got, err := cl.ListCertAlternates(context.Background(), proxy.URL+"/crt-merged")
	if err != nil {
		t.Fatalf("ListCertAlternates through merging proxy: %v", err)
	}
	want := []string{
		"https://example.com/crt/2;p=1",
		"https://example.com/crt/3,x",
		"https://example.com/crt/4",
		"https://example.com/crt/5",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ListCertAlternates merged = %#v; want %#v", got, want)
	}
}

// TestLinkHeaderT122SemicolonDownloadProbe reproduces the reported
// downstream symptom: a ";" bearing alternate-chain URL that the old
// parser truncated produced a 404 on the follow-up download. The probe
// is fully offline against a loopback httptest fixture.
func TestLinkHeaderT122SemicolonDownloadProbe(t *testing.T) {
	const chainPath = "/crt/abc;chain=2"
	mux := http.NewServeMux()
	mux.HandleFunc(chainPath, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PEM-CHAIN"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// The Link response is the merged shape a header-combining proxy
	// would produce. The target carries ";" characters.
	h := http.Header{"Link": {
		"<" + srv.URL + chainPath + `>; rel="alternate", <` + srv.URL + `/crt/other>; rel="index"`,
	}}
	alts := linkHeader(h, "alternate")
	if len(alts) != 1 {
		t.Fatalf("alternates = %#v; want exactly one", alts)
	}
	if alts[0] != srv.URL+chainPath {
		t.Fatalf("alternate target = %q; want verbatim %q", alts[0], srv.URL+chainPath)
	}

	// The verbatim target downloads successfully.
	res, err := http.Get(alts[0])
	if err != nil {
		t.Fatalf("GET verbatim alternate: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET verbatim alternate status = %d; want 200", res.StatusCode)
	}

	// The truncated form the old parser produced misses the fixture and
	// demonstrates why the incident surfaced as a 404.
	truncated := strings.SplitN(alts[0], ";", 2)[0]
	res2, err := http.Get(truncated)
	if err != nil {
		t.Fatalf("GET truncated alternate: %v", err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusNotFound {
		t.Fatalf("truncated target status = %d; want 404 fixture proof", res2.StatusCode)
	}
}
