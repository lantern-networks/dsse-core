package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two administrators acting at once — each removing the other of the last two — must not both go through: the
// last-administrator count and the change it guards happen one at a time.
func TestTwoAdministratorsCannotRemoveEachOther(t *testing.T) {
	for _, act := range []struct {
		name, method, suffix, body string
	}{
		{"suspend", http.MethodPost, "/suspend", ""},
		{"delete", http.MethodDelete, "", ""},
		{"demote", http.MethodPost, "/roles", `{"roles":["auditor"]}`},
	} {
		t.Run(act.name, func(t *testing.T) {
			now := time.Now().UTC()
			store := newLocalAdminCredentialStore("Lantern DSSE")
			seedActiveAdminAccount(t, store, "a@lab.example", "tenant_lab_001", "adm_a", []string{"admin"}, now)
			seedActiveAdminAccount(t, store, "b@lab.example", "tenant_lab_001", "adm_b", []string{"admin"}, now)
			handler, raw := newAdminAccountTestServer(t, store)

			// Hold both requests between the count and the change, where they used to race.
			var arrived sync.WaitGroup
			arrived.Add(2)
			release := make(chan struct{})
			var once sync.Once
			adminLockoutCheckedForTest = func() {
				arrived.Done()
				select {
				case <-release:
				case <-time.After(300 * time.Millisecond): // serialized: the second never arrives while the first waits
				}
			}
			t.Cleanup(func() { adminLockoutCheckedForTest = nil })
			go func() { arrived.Wait(); once.Do(func() { close(release) }) }()

			codes := make([]int, 2)
			var done sync.WaitGroup
			for i, target := range []string{"adm_a", "adm_b"} {
				done.Add(1)
				go func(i int, target string) {
					defer done.Done()
					req := httptest.NewRequest(act.method, "/admin/admins/"+target+act.suffix, strings.NewReader(act.body))
					req.Header.Set("authorization", "Bearer "+raw["admin"])
					if act.body != "" {
						req.Header.Set("content-type", "application/json")
					}
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, req)
					codes[i] = rec.Code
				}(i, target)
			}
			done.Wait()
			once.Do(func() { close(release) })
			ok := 0
			for _, c := range codes {
				if c == http.StatusOK {
					ok++
				}
			}
			if ok != 1 {
				t.Fatalf("%s: %d of the two changes went through (codes %v); exactly one may", act.name, ok, codes)
			}
		})
	}
}
