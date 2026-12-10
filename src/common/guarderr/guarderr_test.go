package guarderr

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/types"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humachi"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/go-chi/chi/v5"
)

// resetOptions restores the process-wide options after a test (tests here must not run in parallel).
func resetOptions(t *testing.T) {
	t.Helper()
	t.Cleanup(func() { Configure(Options{}) })
}

func TestChallenge(t *testing.T) {
	tests := []struct {
		name   string
		opts   Options
		status int
		auth   string
		want   string
	}{
		{"401 no token", Options{}, 401, "", "Bearer"},
		{"401 basic scheme is not bearer", Options{}, 401, "Basic abc", "Bearer"},
		{"401 bearer token", Options{}, 401, "Bearer abc", `Bearer error="invalid_token"`},
		{"401 bearer scheme case-insensitive", Options{}, 401, "bearer abc", `Bearer error="invalid_token"`},
		{"401 bearer without token", Options{}, 401, "Bearer ", "Bearer"},
		{"401 bearer only", Options{}, 401, "Bearer", "Bearer"},
		{"403 bearer token", Options{}, 403, "Bearer abc", `Bearer error="insufficient_scope"`},
		{"403 cookie session has no challenge", Options{}, 403, "", ""},
		{"403 basic has no challenge", Options{}, 403, "Basic abc", ""},
		{"500 has no challenge", Options{}, 500, "Bearer abc", ""},
		{"404 has no challenge", Options{}, 404, "", ""},
		{"disabled", Options{DisableChallenge: true}, 401, "Bearer abc", ""},
		{"realm", Options{Realm: "api"}, 401, "", `Bearer realm="api"`},
		{"realm escaped", Options{Realm: `a"b\c`}, 401, "", `Bearer realm="a\"b\\c"`},
		{"resource metadata", Options{ResourceMetadata: "https://x/.well-known/oauth-protected-resource"}, 401, "", `Bearer resource_metadata="https://x/.well-known/oauth-protected-resource"`},
		{"all params in stable order", Options{Realm: "api", ResourceMetadata: "https://x/m"}, 401, "Bearer t", `Bearer realm="api", error="invalid_token", resource_metadata="https://x/m"`},
		{"403 with realm", Options{Realm: "api"}, 403, "Bearer t", `Bearer realm="api", error="insufficient_scope"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Challenge(tc.opts, tc.status, tc.auth); got != tc.want {
				t.Fatalf("Challenge = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWriteHTTP(t *testing.T) {
	resetOptions(t)
	tests := []struct {
		name       string
		opts       Options
		err        *autherr.AuthError
		auth       string
		wantStatus int
		wantCode   string
		wantChall  string
	}{
		{"nil error is 401", Options{}, nil, "", 401, "UNAUTHORIZED", "Bearer"},
		{"401 with bearer", Options{}, autherr.ErrUnauthorized, "Bearer x", 401, "UNAUTHORIZED", `Bearer error="invalid_token"`},
		{"403 cookie", Options{}, autherr.ErrForbidden, "", 403, string(autherr.ErrForbidden.Code), ""},
		{"403 bearer", Options{}, autherr.ErrForbidden, "Bearer x", 403, string(autherr.ErrForbidden.Code), `Bearer error="insufficient_scope"`},
		{"challenge disabled", Options{DisableChallenge: true}, nil, "", 401, "UNAUTHORIZED", ""},
		{"realm", Options{Realm: "r"}, nil, "", 401, "UNAUTHORIZED", `Bearer realm="r"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			Configure(tc.opts)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()
			WriteHTTP(rec, req, tc.err)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != tc.wantChall {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.wantChall)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body: %v (%s)", err, rec.Body)
			}
			if body["code"] != tc.wantCode || body["message"] == "" {
				t.Fatalf("body = %v", body)
			}
		})
	}

	t.Run("nil request", func(t *testing.T) {
		Configure(Options{})
		rec := httptest.NewRecorder()
		WriteHTTP(rec, nil, nil)
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	})
}

// guardRequest registers GET /probe whose middleware rejects with e, on a goauth-marked or a host API, over
// the mux or chi adapter, and returns the response.
func guardRequest(t *testing.T, adapter string, goauthOp bool, e *autherr.AuthError, auth string) *httptest.ResponseRecorder {
	t.Helper()
	var api huma.API
	var handler http.Handler
	switch adapter {
	case "chi":
		r := chi.NewMux()
		api = humachi.New(r, huma.DefaultConfig("t", "1"))
		handler = r
	default:
		mux := http.NewServeMux()
		api = humago.New(mux, huma.DefaultConfig("t", "1"))
		handler = mux
	}
	if goauthOp {
		api = types.WrapAPI(api)
	}
	api.UseMiddleware(func(ctx huma.Context, next func(huma.Context)) { Write(ctx, e) })
	huma.Register(api, huma.Operation{OperationID: "probe", Method: http.MethodGet, Path: "/probe"},
		func(context.Context, *struct{}) (*struct{}, error) { return nil, nil })
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestWrite(t *testing.T) {
	resetOptions(t)
	for _, adapter := range []string{"mux", "chi"} {
		t.Run(adapter+"/goauth route gets {code,message}", func(t *testing.T) {
			Configure(Options{})
			rec := guardRequest(t, adapter, true, autherr.ErrUnauthorized, "")
			if rec.Code != 401 {
				t.Fatalf("status = %d", rec.Code)
			}
			// Content-Type must survive adapters whose SetStatus flushes headers
			if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
				t.Fatalf("Content-Type = %q", ct)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body: %v (%s)", err, rec.Body)
			}
			if body["code"] != "UNAUTHORIZED" || body["message"] == "" {
				t.Fatalf("body = %v", body)
			}
		})
		t.Run(adapter+"/host route gets problem+json", func(t *testing.T) {
			Configure(Options{})
			rec := guardRequest(t, adapter, false, autherr.ErrUnauthorized, "Bearer abc")
			if rec.Code != 401 {
				t.Fatalf("status = %d", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
				t.Fatalf("Content-Type = %q", ct)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("body: %v (%s)", err, rec.Body)
			}
			if body["status"] != float64(401) || body["title"] == nil {
				t.Fatalf("body = %v", body)
			}
			if _, has := body["code"]; has {
				t.Fatalf("host route must not get the better-auth body: %v", body)
			}
		})
	}

	t.Run("403 cookie request has no challenge", func(t *testing.T) {
		Configure(Options{})
		rec := guardRequest(t, "mux", true, autherr.ErrForbidden, "")
		if rec.Code != 403 || rec.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	})
	t.Run("403 bearer request gets insufficient_scope", func(t *testing.T) {
		Configure(Options{Realm: "api"})
		rec := guardRequest(t, "mux", false, autherr.ErrForbidden, "Bearer abc")
		if rec.Code != 403 || rec.Header().Get("WWW-Authenticate") != `Bearer realm="api", error="insufficient_scope"` {
			t.Fatalf("got %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
	})
	t.Run("nil error is 401", func(t *testing.T) {
		Configure(Options{})
		rec := guardRequest(t, "mux", true, nil, "")
		if rec.Code != 401 {
			t.Fatalf("status = %d", rec.Code)
		}
	})
	t.Run("challenge disabled", func(t *testing.T) {
		Configure(Options{DisableChallenge: true})
		rec := guardRequest(t, "mux", true, autherr.ErrUnauthorized, "")
		if got := rec.Header().Get("WWW-Authenticate"); got != "" {
			t.Fatalf("WWW-Authenticate = %q", got)
		}
	})
	t.Run("custom writer overrides the body but the challenge header is set", func(t *testing.T) {
		var gotStatus int
		var gotCode, gotMsg string
		Configure(Options{Write: func(ctx huma.Context, status int, code, message string) {
			gotStatus, gotCode, gotMsg = status, code, message
			ctx.SetHeader("Content-Type", "text/plain")
			ctx.SetStatus(status)
			_, _ = ctx.BodyWriter().Write([]byte("nope"))
		}})
		for _, goauthOp := range []bool{true, false} {
			rec := guardRequest(t, "chi", goauthOp, autherr.ErrUnauthorized, "")
			if rec.Code != 401 || rec.Body.String() != "nope" || rec.Header().Get("Content-Type") != "text/plain" {
				t.Fatalf("goauthOp=%v: got %d %q %q", goauthOp, rec.Code, rec.Header().Get("Content-Type"), rec.Body)
			}
			if rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatalf("WWW-Authenticate = %q", rec.Header().Get("WWW-Authenticate"))
			}
		}
		if gotStatus != 401 || gotCode != "UNAUTHORIZED" || gotMsg == "" {
			t.Fatalf("writer got %d %q %q", gotStatus, gotCode, gotMsg)
		}
	})
}
