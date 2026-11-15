//go:build integration

package riverit

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arush-sal/leasegate/internal/domain"
	"github.com/arush-sal/leasegate/internal/jobs"
	"github.com/arush-sal/leasegate/internal/jobs/jobstest"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// Restart survival with the real binary: `leasegate worker` is SIGKILLed in
// the middle of a revoke (after the provider write). A second worker finishes
// it from readback without a second write, and the expired grant's revoke ran
// before an older provision job.
func TestWorkerProcessKilledMidJob(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "leasegate")
	build := exec.Command("go", "build", "-o", bin, "github.com/arush-sal/leasegate/cmd/leasegate") //nolint:gosec // G204: temp path
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	path := filepath.Join(dir, "mock.json")
	e := jobstest.New(t, path)
	w := e.Worker(jobstest.Fast)
	expiring := activate(t, e, w, e.ManageableEdge("kill-due"), time.Second)
	later := e.Grant(e.ManageableEdge("kill-new"), time.Hour)
	e.Insert(jobs.ProvisionArgs{GrantID: later.ID}, nil) // older, priority 2
	time.Sleep(1100 * time.Millisecond)
	if res, err := w.Reconcile(ctx, insertClient(t, e)); err != nil || res.Revokes != 1 {
		t.Fatalf("reconcile %+v %v", res, err)
	}
	e.Mock.Delay("Revoke", time.Hour) // the process hangs right after its provider write

	metrics := freeAddr(t)
	cmd := exec.Command(bin, "worker") //nolint:gosec // G204: binary built above
	cmd.Env = append(os.Environ(), "LEASEGATE_ENV=dev", "LEASEGATE_DATABASE_URL="+e.DSN,
		"LEASEGATE_PUBLIC_URL=http://127.0.0.1:8080", "LEASEGATE_METRICS_ADDR="+metrics,
		"LEASEGATE_PROVIDERS_MOCK_STATE_PATH="+path, "LEASEGATE_JOBS_MAX_WORKERS=1",
		"LEASEGATE_JOBS_RECONCILE_EVERY=1s", "LEASEGATE_JOBS_JOB_TIMEOUT=2s", "LEASEGATE_JOBS_RESCUE_AFTER=3s")
	logs := &syncBuf{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	defer func() {
		if t.Failed() {
			t.Logf("worker logs:\n%s", logs.String())
		}
	}()
	jobstest.Eventually(t, 30*time.Second, "worker wrote the revoke", func() bool { return e.Mock.Calls("Revoke") == 1 })
	for path, want := range map[string]string{"/health/ready": "", "/metrics": "leasegate_terraform_blocks"} {
		resp, err := http.Get("http://" + metrics + path) //nolint:noctx // test probe
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), want) {
			t.Fatalf("GET %s: %d %q", path, resp.StatusCode, body)
		}
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	if s, _ := e.State(later.ID); s != string(domain.GrantPlanned) {
		t.Fatalf("provision ran before the expired revoke: %s", s)
	}
	if s, _ := e.State(expiring); s != string(domain.GrantRevoking) {
		t.Fatalf("after kill %s, want REVOKING", s)
	}
	e.Mock.Delay("Revoke", 0)
	o := jobstest.Fast
	o.ReconcileEvery, o.JobTimeout, o.RescueAfter = 500*time.Millisecond, 2*time.Second, 3*time.Second
	jobstest.Start(t, e.Worker(o))
	e.WaitState(expiring, domain.GrantRevoked, 60*time.Second)
	e.WaitState(later.ID, domain.GrantActive, 60*time.Second)
	if n := e.Mock.Calls("Revoke"); n != 1 {
		t.Fatalf("Revoke %d, want 1 (second worker read back first)", n)
	}
	e.VerifyChain("grant", expiring)
}
