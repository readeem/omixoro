package fetch

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/readeem/omixoro/internal/uplink"
)

var ErrDirectRequired = errors.New("direct download needs approval")

type directPermission struct{}
type requestCancellation struct{}

// RoutedTransport retries connection establishment once through the uplink.
// TLS and HTTP run after dialing, so their failures cannot trigger recovery.
// When available is non-nil, direct approval is requested only if it reports
// an uplink is present.
func RoutedTransport(proxy, direct func(context.Context, string, string) (net.Conn, error), available func(context.Context) error) *http.Transport {
	transport := defaultTransport()
	// A recovered direct connection must not keep bypassing a healthy proxy.
	transport.DisableKeepAlives = true
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		// net/http detaches dialing from request cancellation to reuse connections.
		// This transport cannot reuse them, and recovery belongs to one download.
		if request, ok := ctx.Value(requestCancellation{}).(context.Context); ok {
			ctx = request
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		attempt, cancel := context.WithTimeout(ctx, uplink.Timeout)
		conn, err := proxy(attempt, network, address)
		cancel()
		if err == nil || ctx.Err() != nil || !uplink.Recoverable(err) {
			return conn, err
		}
		if allowed, _ := ctx.Value(directPermission{}).(bool); !allowed {
			if available != nil {
				if uerr := available(ctx); uerr != nil {
					return nil, uerr
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			return nil, ErrDirectRequired
		}
		if dial, ok := errors.AsType[*uplink.DownloadDialError](err); ok {
			address = dial.Destination.String()
		}
		return direct(ctx, network, address)
	}
	return transport
}
