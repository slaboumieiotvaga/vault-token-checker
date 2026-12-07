package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	tokenKey       = "VAULT_TOKEN"
	serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount/"
)

type api struct {
	client  *http.Client
	address string
}

func newAPI(address, caFile string) (api, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return api{}, errors.New("invalid API address")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return api{}, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return api{}, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return api{}, errors.New("CA file contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return api{client, strings.TrimRight(address, "/")}, nil
}

func (a api) get(ctx context.Context, path string, headers http.Header, result any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.address+path, nil)
	if err != nil {
		return 0, errors.New("cannot create API request")
	}
	req.Header = headers
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, errors.New("API request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusForbidden {
		if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
			return resp.StatusCode, fmt.Errorf("invalid API response (HTTP %d)", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

type reference struct {
	Name     string
	Key      string
	Optional bool
}

type container struct {
	Env []struct {
		Name      string
		Value     string
		ValueFrom *struct {
			SecretKeyRef    *reference
			ConfigMapKeyRef *reference
		}
	}
	EnvFrom []struct {
		Prefix       string
		SecretRef    *reference
		ConfigMapRef *reference
	}
}

type statefulSet struct {
	Metadata struct {
		Name      string
		Namespace string
	}
	Spec struct {
		Template struct {
			Spec struct {
				Containers     []container
				InitContainers []container
			}
		}
	}
}

type kubernetes struct {
	api
	tokenFile string
}

func (k kubernetes) get(ctx context.Context, path string, result any) (int, error) {
	headers := make(http.Header)
	if k.tokenFile != "" {
		token, err := os.ReadFile(k.tokenFile)
		if err != nil {
			return 0, errors.New("cannot read Kubernetes service account token")
		}
		headers.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	return k.api.get(ctx, path, headers, result)
}

func (k kubernetes) list(ctx context.Context) ([]statefulSet, error) {
	var sets []statefulSet
	continuation := ""
	for {
		query := url.Values{"limit": {"200"}, "continue": {continuation}}
		var page struct {
			Metadata struct{ Continue string }
			Items    []statefulSet
		}
		status, err := k.get(ctx, "/apis/apps/v1/statefulsets?"+query.Encode(), &page)
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("listing StatefulSets returned HTTP %d", status)
		}
		sets = append(sets, page.Items...)
		continuation = page.Metadata.Continue
		if continuation == "" {
			return sets, nil
		}
	}
}

func (k kubernetes) readKey(ctx context.Context, namespace, resource string, ref *reference, key string, envFrom bool) (string, bool, error) {
	path := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/" + resource + "/" + url.PathEscape(ref.Name)
	var object struct{ Data map[string]json.RawMessage }
	status, err := k.get(ctx, path, &object)
	if err != nil {
		return "", false, err
	}
	if status == http.StatusNotFound && ref.Optional {
		return "", false, nil
	}
	if status != http.StatusOK {
		return "", false, fmt.Errorf("reading %s returned HTTP %d", resource, status)
	}
	data, found := object.Data[key]
	if !found {
		if ref.Optional || envFrom {
			return "", false, nil
		}
		return "", false, fmt.Errorf("key missing from %s", resource)
	}
	var value string
	if resource == "secrets" {
		var decoded []byte
		err = json.Unmarshal(data, &decoded)
		value = string(decoded)
	} else {
		err = json.Unmarshal(data, &value)
	}
	if err != nil {
		return "", false, fmt.Errorf("invalid value from %s", resource)
	}
	return value, true, nil
}

func (k kubernetes) containerToken(ctx context.Context, namespace string, c container) (string, bool, error) {
	for i := len(c.Env) - 1; i >= 0; i-- {
		env := c.Env[i]
		if env.Name != tokenKey {
			continue
		}
		if env.ValueFrom == nil {
			value := strings.ReplaceAll(env.Value, "$$", "\x00")
			if strings.Contains(value, "$(") {
				return "", false, errors.New("VAULT_TOKEN uses Kubernetes variable expansion")
			}
			return strings.ReplaceAll(value, "\x00", "$"), true, nil
		}
		source := env.ValueFrom
		var resource string
		var ref *reference
		switch {
		case source.SecretKeyRef != nil:
			resource, ref = "secrets", source.SecretKeyRef
		case source.ConfigMapKeyRef != nil:
			resource, ref = "configmaps", source.ConfigMapKeyRef
		default:
			return "", false, errors.New("unsupported VAULT_TOKEN valueFrom")
		}
		if value, found, err := k.readKey(ctx, namespace, resource, ref, ref.Key, false); found || err != nil {
			return value, found, err
		}
	}
	for i := len(c.EnvFrom) - 1; i >= 0; i-- {
		source := c.EnvFrom[i]
		if !strings.HasPrefix(tokenKey, source.Prefix) || source.Prefix == tokenKey {
			continue
		}
		key := strings.TrimPrefix(tokenKey, source.Prefix)
		if source.SecretRef != nil {
			if value, found, err := k.readKey(ctx, namespace, "secrets", source.SecretRef, key, true); found || err != nil {
				return value, found, err
			}
		}
		if source.ConfigMapRef != nil {
			if value, found, err := k.readKey(ctx, namespace, "configmaps", source.ConfigMapRef, key, true); found || err != nil {
				return value, found, err
			}
		}
	}
	return "", false, nil
}

type vault struct {
	api
	namespace string
}

func (v vault) lookup(ctx context.Context, token string) (int64, error) {
	headers := make(http.Header)
	headers.Set("X-Vault-Token", token)
	if v.namespace != "" {
		headers.Set("X-Vault-Namespace", v.namespace)
	}
	var result struct {
		Data   struct{ TTL *int64 }
		Errors []string
	}
	status, err := v.get(ctx, "/v1/auth/token/lookup-self", headers, &result)
	if err != nil {
		return 0, err
	}
	if status == http.StatusForbidden {
		for _, message := range result.Errors {
			if strings.EqualFold(strings.TrimSpace(message), "invalid token") {
				return -1, nil
			}
		}
	}
	if status != http.StatusOK {
		return 0, fmt.Errorf("Vault lookup-self returned HTTP %d", status)
	}
	if result.Data.TTL == nil || *result.Data.TTL < 0 {
		return 0, errors.New("Vault lookup-self returned invalid TTL")
	}
	return *result.Data.TTL, nil
}

type check struct {
	ttl int64
	err error
}

var labelEscape = strings.NewReplacer("\\", "\\\\", "\n", "\\n", "\"", "\\\"")

func collect(ctx context.Context, k kubernetes, v vault) (string, error) {
	sets, err := k.list(ctx)
	if err != nil {
		return "", err
	}
	var metrics strings.Builder
	metrics.WriteString("# HELP token_ttl Vault token TTL in seconds, or -1 if invalid or the check failed.\n# TYPE token_ttl gauge\n")
	checks := make(map[string]check)
	failed := 0
	for _, set := range sets {
		if ctx.Err() != nil {
			return "", errors.New("collection timed out")
		}
		namespace, name := set.Metadata.Namespace, set.Metadata.Name
		var minimum int64
		hasTTL, incomplete := false, false
		pod := set.Spec.Template.Spec
		for _, containers := range [][]container{pod.Containers, pod.InitContainers} {
			for _, c := range containers {
				token, found, err := k.containerToken(ctx, namespace, c)
				if err != nil {
					slog.Error("reading VAULT_TOKEN failed", "namespace", namespace, "statefulset", name, "error", err)
					incomplete = true
					continue
				}
				if !found || token == "" {
					continue
				}
				result, cached := checks[token]
				if !cached {
					result.ttl, result.err = v.lookup(ctx, token)
					checks[token] = result
				}
				if result.err != nil {
					slog.Error("Vault token check failed", "namespace", namespace, "statefulset", name, "error", result.err)
					incomplete = true
					continue
				}
				if !hasTTL || result.ttl < minimum {
					minimum, hasTTL = result.ttl, true
				}
			}
		}
		if incomplete {
			failed++
			minimum = -1
		}
		if hasTTL || incomplete {
			ttl := strconv.FormatFloat(float64(minimum), 'g', -1, 64)
			fmt.Fprintf(&metrics, "token_ttl{engine=\"insure-users\",secret=\"%s\",namespace=\"%s\"} %s\n",
				labelEscape.Replace(name), labelEscape.Replace(namespace), ttl)
		}
	}
	if ctx.Err() != nil {
		return "", errors.New("collection timed out")
	}
	fmt.Fprintf(&metrics, "# HELP vault_token_checker_failed_statefulsets StatefulSets with an incomplete token check.\n# TYPE vault_token_checker_failed_statefulsets gauge\nvault_token_checker_failed_statefulsets %d\n", failed)
	return metrics.String(), nil
}

func envDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func fatal(message string, args ...any) {
	slog.Error(message, args...)
	os.Exit(1)
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	vaultAPI, err := newAPI(os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_CACERT"))
	if err != nil {
		fatal("invalid Vault configuration", "error", err)
	}
	address := os.Getenv("KUBE_API_URL")
	tokenFile, caFile := os.Getenv("KUBE_TOKEN_FILE"), os.Getenv("KUBE_CA_FILE")
	if address == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			fatal("run inside Kubernetes or set KUBE_API_URL")
		}
		address = "https://" + net.JoinHostPort(host, port)
		tokenFile = envDefault("KUBE_TOKEN_FILE", serviceAccount+"token")
		caFile = envDefault("KUBE_CA_FILE", serviceAccount+"ca.crt")
	}
	kubeAPI, err := newAPI(address, caFile)
	if err != nil {
		fatal("invalid Kubernetes configuration", "error", err)
	}
	interval, err := time.ParseDuration(envDefault("SCAN_INTERVAL", "12h"))
	if err != nil || interval <= 0 {
		fatal("SCAN_INTERVAL must be a positive duration")
	}
	timeout, err := time.ParseDuration(envDefault("SCAN_TIMEOUT", "5m"))
	if err != nil || timeout <= 0 {
		fatal("SCAN_TIMEOUT must be a positive duration")
	}
	k := kubernetes{kubeAPI, tokenFile}
	v := vault{vaultAPI, os.Getenv("VAULT_NAMESPACE")}
	var snapshot atomic.Pointer[string]
	go func() {
		for {
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			metrics, err := collect(ctx, k, v)
			cancel()
			if err != nil {
				slog.Error("collection failed", "error", err)
				snapshot.Store(nil)
			} else {
				snapshot.Store(&metrics)
			}
			time.Sleep(interval)
		}
	}()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		metrics := snapshot.Load()
		if metrics == nil {
			http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		fmt.Fprint(w, *metrics)
	})
	server := &http.Server{
		Addr:              envDefault("LISTEN_ADDR", ":8080"),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	fatal("metrics HTTP server stopped", "error", server.ListenAndServe())
}
