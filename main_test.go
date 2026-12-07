package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCollect(t *testing.T) {
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/apps/v1/statefulsets":
			if r.URL.Query().Get("continue") != "" {
				fmt.Fprint(w, `{"items":[{"metadata":{"name":"denied","namespace":"prod"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"VAULT_TOKEN","value":"no-access"}]}]}}}}]}`)
				return
			}
			fmt.Fprint(w, `{"metadata":{"continue":"next"},"items":[
				{"metadata":{"name":"worker","namespace":"prod"},"spec":{"template":{"spec":{"containers":[{"env":[{"name":"VAULT_TOKEN","valueFrom":{"secretKeyRef":{"name":"vault","key":"token"}}}]}]}}}},
				{"metadata":{"name":"worker","namespace":"stage"},"spec":{"template":{"spec":{"containers":[{"envFrom":[{"prefix":"VAULT_","configMapRef":{"name":"vault"}}]}]}}}},
				{"metadata":{"name":"empty","namespace":"prod"}}
			]}`)
		case "/api/v1/namespaces/prod/secrets/vault":
			fmt.Fprint(w, `{"data":{"token":"YWN0aXZl"}}`)
		case "/api/v1/namespaces/stage/configmaps/vault":
			fmt.Fprint(w, `{"data":{"TOKEN":"expired"}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kube.Close()

	vaultServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/token/lookup-self" {
			http.NotFound(w, r)
			return
		}
		switch r.Header.Get("X-Vault-Token") {
		case "active":
			fmt.Fprint(w, `{"data":{"ttl":21089846}}`)
		case "expired":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"errors":["permission denied","invalid token"]}`)
		default:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"errors":["permission denied"]}`)
		}
	}))
	defer vaultServer.Close()

	kubeAPI, err := newAPI(kube.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	vaultAPI, err := newAPI(vaultServer.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := collect(context.Background(), kubernetes{api: kubeAPI}, vault{api: vaultAPI})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`token_ttl{engine="insure-users",secret="worker",namespace="prod"} 2.1089846e+07`,
		`token_ttl{engine="insure-users",secret="worker",namespace="stage"} -1`,
		"vault_token_checker_failed_statefulsets 1",
		`token_ttl{engine="insure-users",secret="denied",namespace="prod"} -1`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
	if strings.Count(got, "token_ttl{") != 3 {
		t.Errorf("unexpected token_ttl samples:\n%s", got)
	}
}
