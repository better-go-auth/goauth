package humaadapter

import (
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

// ExposeHeaderName is the CORS response header that lists which response headers browsers may read.
const ExposeHeaderName = "Access-Control-Expose-Headers"

// ExposeResponseHeader adds name to the response's Access-Control-Expose-Headers, keeping whatever an earlier
// middleware (for example a CORS layer) already put there. It never reads the request header of the same
// name: that header is client input, not the response.
//   - net/http based adapters (humago): the response header map is merged into one value;
//   - other adapters have no response-header getter on huma.Context, so the name is appended as an extra
//     header value (HTTP combines repeated Access-Control-Expose-Headers fields; Fiber joins them with ", ").
func ExposeResponseHeader(ctx huma.Context, name string) {
	// Step 1: net/http response writer reachable: merge into a single header value
	if w := humagoResponseHeader(ctx); w != nil {
		current := strings.Join(w.Values(ExposeHeaderName), ", ")
		w.Set(ExposeHeaderName, appendExposeValue(current, name))
		return
	}
	// Step 2: any other adapter: add one more value
	ctx.AppendHeader(ExposeHeaderName, name)
}

// humagoResponseHeader returns the response header map of a humago context (nil for other adapters).
func humagoResponseHeader(ctx huma.Context) (h headerMap) {
	defer func() { _ = recover() }()
	_, w := humago.Unwrap(ctx)
	if w == nil {
		return nil
	}
	return w.Header()
}

// headerMap is the part of http.Header ExposeResponseHeader needs.
type headerMap interface {
	Set(key, value string)
	Values(key string) []string
}

// appendExposeValue adds toAdd to a comma separated header value unless it is already listed.
func appendExposeValue(current, toAdd string) string {
	if strings.TrimSpace(current) == "" {
		return toAdd
	}
	for _, p := range strings.Split(current, ",") {
		if strings.EqualFold(strings.TrimSpace(p), toAdd) {
			return current
		}
	}
	return current + ", " + toAdd
}
