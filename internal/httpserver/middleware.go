//lint:file-ignore U1000 Some code in this file is used later

package httpserver

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/bootdotdev/learn-web-security/internal/accounts"
	"github.com/bootdotdev/learn-web-security/internal/httpx"
	"github.com/bootdotdev/learn-web-security/internal/logging"
	"github.com/bootdotdev/learn-web-security/internal/templates"
)

type middleware func(http.Handler) http.Handler

func applyMiddleware(handler http.Handler, middlewareChain ...middleware) http.Handler {
	for _, currentMiddleware := range slices.Backward(middlewareChain) {
		handler = currentMiddleware(handler)
	}
	return handler
}

func permissiveCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if origin := request.Header.Get("Origin"); origin != "" {
			responseWriter.Header().Set("Access-Control-Allow-Origin", origin)
			responseWriter.Header().Set("Access-Control-Allow-Credentials", "true")
			responseWriter.Header().Set("Vary", "Origin")
		}
		if request.Method == http.MethodOptions {
			responseWriter.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			responseWriter.Header().Set("Access-Control-Allow-Headers", request.Header.Get("Access-Control-Request-Headers"))
			responseWriter.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(responseWriter, request)
	})
}

func cspNonce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			http.Error(responseWriter, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		nonce := base64.StdEncoding.EncodeToString(nonceBytes)
		request = request.WithContext(httpx.WithCSPNonce(request.Context(), nonce))
		next.ServeHTTP(responseWriter, request)
	})
}

func globalHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		responseWriter.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		responseWriter.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		responseWriter.Header().Set("Origin-Agent-Cluster", "?1")
		responseWriter.Header().Set("X-DNS-Prefetch-Control", "off")
		responseWriter.Header().Set("X-Download-Options", "noopen")
		responseWriter.Header().Set("X-Permitted-Cross-Domain-Policies", "none")
		responseWriter.Header().Set("X-XSS-Protection", "0")
		next.ServeHTTP(responseWriter, request)
	})
}

func generateRequestUUID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		newUUID := uuid.NewV4()
		responseWriter.Header().Set("X-Request-ID", newUUID.String())
		newContext := context.WithValue(request.Context(), "RequestID", newUUID)
		newRequest := request.Clone(newContext)
		next.ServeHTTP(responseWriter, newRequest)
	})

}

func securityHeaders(apply_csp, apply_xcontenttypeoptions, apply_xframeoptions, apply_refferpolicy bool) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(responseWriter http.ResponseWriter, request *http.Request) {
				if apply_csp {
					nonce := httpx.CSPNonce(request.Context())

					CSP.default_src.SetValue("'self'")
					CSP.script_src.SetValue("'self'", fmt.Sprintf("'nonce-%s'", nonce))
					CSP.style_src.SetValue("'self'")
					CSP.img_src.SetValue("'self'", "data:")
					CSP.frame_src.SetValue("'self'")
					CSP.object_src.SetValue("'none'")
					CSP.base_uri.SetValue("'self'")
					CSP.form_action.SetValue("'self'")
					CSP.frame_ancestors.SetValue("'self'")
					responseWriter.Header().Set("Content-Security-Policy", CSP.convertAllString())

				}
				if apply_xcontenttypeoptions {
					responseWriter.Header().Set("X-Content-Type-Options", "nosniff")
				}
				if apply_xframeoptions {
					responseWriter.Header().Set("X-Frame-Options", "SAMEORIGIN")
				}
				if apply_refferpolicy {
					responseWriter.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
				}
				next.ServeHTTP(responseWriter, request)
			},
		)
	}
}

func customCORS(origin, credentials, methods, headers string) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			if origin != "" {
				responseWriter.Header().Set("Access-Control-Allow-Origin", origin)
			}
			if credentials != "" {
				responseWriter.Header().Set("Access-Control-Allow-Credentials", credentials)
			}
			if methods != "" {
				responseWriter.Header().Set("Access-Control-Allow-Methods", methods)
			}
			if headers != "" {
				responseWriter.Header().Set("Access-Control-Allow-Headers", headers)
			}
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func setResponseHeader(key, value string) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			responseWriter.Header().Set(key, value)
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func sourceValidation(appOrigin string, renderer *templates.Renderer) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodPost {
				next.ServeHTTP(responseWriter, request)
				return
			}

			if !isTrustedSource(request, appOrigin) {
				if err := httpx.RespondWithErrorPage(
					responseWriter,
					renderer,
					http.StatusForbidden,
					"CSRF",
					"bruh",
				); err != nil {
					http.Error(responseWriter, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}

			next.ServeHTTP(responseWriter, request)
		})
	}
}

func isTrustedSource(request *http.Request, appOrigin string) bool {
	origin := request.Header.Get("Origin")
	referer := request.Header.Get("Referer")

	if request.Method == http.MethodPost {
		if strings.Compare(origin, "") != 0 {
			if strings.Compare(appOrigin, origin) != 0 {
				return false
			}
		} else {
			refURL, err := url.Parse(referer)
			if err != nil {
				return false
			}
			parsedReferer := fmt.Sprintf("%s://%s", refURL.Scheme, refURL.Host)
			if strings.Compare(appOrigin, parsedReferer) != 0 {
				return false
			}
		}
	}

	return true
}

func recoverPanics(logger *logging.Logger, renderer *templates.Renderer) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			defer func() {
				if recovered := recover(); recovered != nil {
					_ = logger.Event("unhandled_error", map[string]any{
						"method":  request.Method,
						"path":    request.URL.Path,
						"message": fmt.Sprint(recovered),
					})
					if err := httpx.RespondWithErrorPage(responseWriter, renderer, http.StatusInternalServerError, "Unhandled Error", fmt.Sprint(recovered)); err != nil {
						http.Error(responseWriter, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				}
			}()
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func LoadShedder(maxConcurrent int, retryAfterSeconds int) func(http.Handler) http.Handler {
	if maxConcurrent < 1 {
		panic("maxConcurrent is non positive")
	}
	if retryAfterSeconds < 1 {
		panic("retryAfterSeconds is non positive")
	}
	requests := make(chan struct{}, maxConcurrent)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			responseWriter.Header().Set("X-In-Flight-Limit", strconv.FormatInt(int64(maxConcurrent), 10))
			select {
			case requests <- struct{}{}:
				defer func() { <-requests }()
				next.ServeHTTP(responseWriter, request)
			default:
				responseWriter.Header().Set("Retry-After", strconv.FormatInt(int64(retryAfterSeconds), 10))
				httpx.RespondWithJSON(responseWriter, http.StatusServiceUnavailable, map[string]string{"error": "Service is at capacity"})
			}
		})
	}
}

func SearchThrottle(renderer *templates.Renderer) func(http.Handler) http.Handler {
	options := rateLimitOptions{window: time.Second, maximum: 5, key: stringAsKey("lolkey")}
	return func(next http.Handler) http.Handler {
		validateRateLimitOptions(options)
		fWindowLimiter := newFixedWindowLimiter(options)
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			state, isRateLimited := fWindowLimiter.consume(request)
			if isRateLimited {
				fWindowLimiter.reject(responseWriter, request, state)
				if err := httpx.RespondWithErrorPage(responseWriter, renderer, 429, "Search Is Busy", "Try again shortly."); err != nil {
					http.Error(responseWriter, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				}
				return
			}
			setRateLimitHeaders(responseWriter, state)
			next.ServeHTTP(responseWriter, request)
		})
	}
}

type rateLimitCounter struct {
	count   int
	resetAt time.Time
}

type rateLimitOptions struct {
	window  time.Duration
	maximum int
	key     func(*http.Request) string
	onLimit func(http.ResponseWriter, *http.Request, rateLimitState)
	now     func() time.Time
}

type rateLimitState struct {
	limit             int
	remaining         int
	resetAt           time.Time
	retryAfterSeconds int
}

type fixedWindowLimiter struct {
	options       rateLimitOptions
	counters      map[string]rateLimitCounter
	countersMutex sync.Mutex
	nextSweepAt   time.Time
}

func newFixedWindowLimiter(options rateLimitOptions) *fixedWindowLimiter {
	validateRateLimitOptions(options)
	if options.now == nil {
		options.now = time.Now
	}
	if options.key == nil {
		options.key = clientIPKey
	}
	return &fixedWindowLimiter{
		options:     options,
		counters:    make(map[string]rateLimitCounter),
		nextSweepAt: options.now().Add(options.window),
	}
}

func validateRateLimitOptions(options rateLimitOptions) {
	if options.window <= 0 {
		panic("rate-limit window must be positive")
	}
	if options.maximum <= 0 {
		panic("rate-limit maximum must be positive")
	}
}

func (limiter *fixedWindowLimiter) consume(request *http.Request) (rateLimitState, bool) {
	now := limiter.options.now()
	key := limiter.options.key(request)

	limiter.countersMutex.Lock()
	defer limiter.countersMutex.Unlock()
	limiter.sweepExpiredCounters(now)

	counter, exists := limiter.counters[key]
	if !exists || !now.Before(counter.resetAt) {
		counter = rateLimitCounter{resetAt: now.Add(limiter.options.window)}
	}
	retryAfterSeconds := max(1, int(math.Ceil(counter.resetAt.Sub(now).Seconds())))
	if counter.count >= limiter.options.maximum {
		return rateLimitState{
			limit:             limiter.options.maximum,
			remaining:         0,
			resetAt:           counter.resetAt,
			retryAfterSeconds: retryAfterSeconds,
		}, true
	}

	counter.count++
	limiter.counters[key] = counter
	return rateLimitState{
		limit:             limiter.options.maximum,
		remaining:         limiter.options.maximum - counter.count,
		resetAt:           counter.resetAt,
		retryAfterSeconds: retryAfterSeconds,
	}, false
}

func (limiter *fixedWindowLimiter) sweepExpiredCounters(now time.Time) {
	if now.Before(limiter.nextSweepAt) {
		return
	}
	for counterKey, counter := range limiter.counters {
		if !now.Before(counter.resetAt) {
			delete(limiter.counters, counterKey)
		}
	}
	limiter.nextSweepAt = now.Add(limiter.options.window)
}

func (limiter *fixedWindowLimiter) reject(responseWriter http.ResponseWriter, request *http.Request, state rateLimitState) {
	setRateLimitHeaders(responseWriter, state)
	responseWriter.Header().Set("Retry-After", strconv.Itoa(state.retryAfterSeconds))
	if limiter.options.onLimit != nil {
		limiter.options.onLimit(responseWriter, request, state)
		return
	}
	httpx.RespondWithJSON(responseWriter, http.StatusTooManyRequests, map[string]string{"error": "Too many requests"})
}

func fixedWindowRateLimiter(options rateLimitOptions) middleware {
	validateRateLimitOptions(options)
	fWindowLimiter := newFixedWindowLimiter(options)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			state, isRateLimited := fWindowLimiter.consume(request)
			if isRateLimited {
				fWindowLimiter.reject(responseWriter, request, state)
				return
			}
			setRateLimitHeaders(responseWriter, state)
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func fwRateLimiterProxy(window time.Duration, maximum int, options Options) middleware {
	return fixedWindowRateLimiter(rateLimitOptions{
		window:  window,
		maximum: maximum,
		key:     clientIPKeyWithTrustedProxies(options.TrustedProxyHops),
	})
}

func setRateLimitHeaders(responseWriter http.ResponseWriter, state rateLimitState) {
	responseWriter.Header().Set("RateLimit-Limit", strconv.Itoa(state.limit))
	responseWriter.Header().Set("RateLimit-Remaining", strconv.Itoa(state.remaining))
	responseWriter.Header().Set("RateLimit-Reset", strconv.FormatInt(state.resetAt.Unix()+boolToInt64(state.resetAt.Nanosecond() > 0), 10))
}

func clientIPKey(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if request.RemoteAddr != "" {
		return request.RemoteAddr
	}
	return "unknown"
}

func clientIPKeyWithTrustedProxies(trustedProxyHops int) func(*http.Request) string {
	return func(request *http.Request) string {
		if trustedProxyHops > 0 {
			forwardedAddresses := strings.Split(request.Header.Get("X-Forwarded-For"), ",")
			selectedIndex := len(forwardedAddresses) - trustedProxyHops
			if selectedIndex >= 0 && selectedIndex < len(forwardedAddresses) {
				if selectedAddress := strings.TrimSpace(forwardedAddresses[selectedIndex]); selectedAddress != "" {
					return selectedAddress
				}
			}
		}
		return clientIPKey(request)
	}
}

func emailAsKey() func(*http.Request) string {
	return func(request *http.Request) string {
		email, err := httpx.FormValue(request, "email")
		if err != nil {
			return ""
		}
		email = accounts.NormalizeEmail(email)
		return email
	}
}

func stringAsKey(key string) func(*http.Request) string {
	return func(_ *http.Request) string {
		return key
	}
}

func boolToInt64(value bool) int64 {
	if value {
		return 1
	}
	return 0
}
