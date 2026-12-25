package remotestore

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/experimental/sessionadmission"
	"github.com/sagernet/sing-box/experimental/sessionadmission/remotestore/managerpb"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

// activityStub is a SessionManagerServer that mints a distinct lease per
// Acquire and answers RenewLease with scripted expired / evicted sets, so the
// RemoteStore's activity reporting and eviction handling can be driven over a
// real gRPC channel.
type activityStub struct {
	managerpb.UnimplementedSessionManagerServer

	mu          sync.Mutex
	seq         int
	acquireReqs []*managerpb.AcquireSessionRequest
	renewReqs   []*managerpb.RenewLeaseRequest
	renewErr    error
	expired     []string
	evicted     []string
}

func (s *activityStub) AcquireSession(_ context.Context, req *managerpb.AcquireSessionRequest) (*managerpb.AcquireSessionResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	s.acquireReqs = append(s.acquireReqs, proto.Clone(req).(*managerpb.AcquireSessionRequest))
	return &managerpb.AcquireSessionResponse{Admitted: true, LeaseId: "lease-" + strconv.Itoa(s.seq), Ttl: 30000}, nil
}

func (s *activityStub) RenewLease(_ context.Context, req *managerpb.RenewLeaseRequest) (*managerpb.RenewLeaseResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewReqs = append(s.renewReqs, proto.Clone(req).(*managerpb.RenewLeaseRequest))
	if s.renewErr != nil {
		return nil, s.renewErr
	}
	gone := map[string]bool{}
	for _, id := range s.expired {
		gone[id] = true
	}
	var valid []string
	for _, id := range req.GetLeaseId() {
		if !gone[id] {
			valid = append(valid, id)
		}
	}
	return &managerpb.RenewLeaseResponse{Valid: valid, Expired: s.expired, Evicted: s.evicted}, nil
}

func (s *activityStub) ReleaseSession(context.Context, *managerpb.ReleaseSessionRequest) (*managerpb.ReleaseSessionResponse, error) {
	return &managerpb.ReleaseSessionResponse{Released: true}, nil
}

func (s *activityStub) NodeHeartbeat(context.Context, *managerpb.NodeHeartbeatRequest) (*managerpb.NodeHeartbeatResponse, error) {
	return &managerpb.NodeHeartbeatResponse{}, nil
}

func (s *activityStub) lastRenew(t *testing.T) *managerpb.RenewLeaseRequest {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.renewReqs) == 0 {
		t.Fatal("no RenewLease call recorded")
	}
	return s.renewReqs[len(s.renewReqs)-1]
}

func (s *activityStub) script(expired, evicted []string, err error) {
	s.mu.Lock()
	s.expired, s.evicted, s.renewErr = expired, evicted, err
	s.mu.Unlock()
}

func startActivityStub(t *testing.T, stub *activityStub) *RemoteStore {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	managerpb.RegisterSessionManagerServer(srv, stub)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(SigningClientInterceptor(testNodeID, testSecret, time.Now)),
	)
	if err != nil {
		t.Fatalf("dial bufconn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return newRemoteStore(t, conn, 0) // heartbeat interval: 1h, renewals driven by hand
}

func sorted(ids []string) []string {
	out := append([]string(nil), ids...)
	sort.Strings(out)
	return out
}

func sameIDs(got, want []string) bool {
	g, w := sorted(got), sorted(want)
	if len(g) != len(w) {
		return false
	}
	for i := range g {
		if g[i] != w[i] {
			return false
		}
	}
	return true
}

func mustTrack(t *testing.T, rs *RemoteStore, device string) (func(), *sessionadmission.Activity) {
	t.Helper()
	release, activity, ok, err := rs.AcquireWithActivity(context.Background(), "u1", device, 1)
	if err != nil || !ok || activity == nil {
		t.Fatalf("AcquireWithActivity: ok=%v err=%v activity=%v", ok, err, activity)
	}
	return release, activity
}

var _ sessionadmission.ActivityStore = (*RemoteStore)(nil)

// AcquireWithActivity asks the manager to track the lease; Acquire does not.
// Both send the device key verbatim.
func TestAcquireWithActivitySetsTracksActivity(t *testing.T) {
	stub := &activityStub{}
	rs := startActivityStub(t, stub)
	mustTrack(t, rs, "198.51.100.1")
	if _, ok, err := rs.Acquire(context.Background(), "u1", "198.51.100.2", 1); !ok || err != nil {
		t.Fatalf("Acquire: ok=%v err=%v", ok, err)
	}
	stub.mu.Lock()
	defer stub.mu.Unlock()
	if len(stub.acquireReqs) != 2 {
		t.Fatalf("acquires = %d, want 2", len(stub.acquireReqs))
	}
	if r := stub.acquireReqs[0]; !r.GetTracksActivity() || r.GetDeviceKey() != "198.51.100.1" {
		t.Fatalf("tracked acquire: tracks=%v key=%q", r.GetTracksActivity(), r.GetDeviceKey())
	}
	if r := stub.acquireReqs[1]; r.GetTracksActivity() || r.GetDeviceKey() != "198.51.100.2" {
		t.Fatalf("plain acquire: tracks=%v key=%q", r.GetTracksActivity(), r.GetDeviceKey())
	}
}

// A renewal lists every live lease, and as active only the tracked ones whose
// connection moved data since the previous renewal.
func TestRenewReportsOnlyLeasesThatMovedData(t *testing.T) {
	stub := &activityStub{}
	rs := startActivityStub(t, stub)
	_, busy := mustTrack(t, rs, "198.51.100.1") // lease-1
	mustTrack(t, rs, "198.51.100.2")            // lease-2, silent
	if _, ok, _ := rs.Acquire(context.Background(), "u1", "198.51.100.3", 1); !ok {
		t.Fatal("plain acquire") // lease-3, untracked
	}

	busy.Touch()
	rs.renewAll()
	req := stub.lastRenew(t)
	if !sameIDs(req.GetLeaseId(), []string{"lease-1", "lease-2", "lease-3"}) {
		t.Fatalf("lease_id = %v", req.GetLeaseId())
	}
	if !sameIDs(req.GetActiveLeaseId(), []string{"lease-1"}) {
		t.Fatalf("active_lease_id = %v, want [lease-1]", req.GetActiveLeaseId())
	}

	rs.renewAll()
	if got := stub.lastRenew(t).GetActiveLeaseId(); len(got) != 0 {
		t.Fatalf("no traffic since the last renewal, got active %v", got)
	}
}

// A renewal that fails must not lose the traffic it was carrying, or a busy
// connection would look idle to the manager on the next one.
func TestRenewFailureKeepsTrafficMarks(t *testing.T) {
	stub := &activityStub{}
	rs := startActivityStub(t, stub)
	_, busy := mustTrack(t, rs, "198.51.100.1")
	busy.Touch()

	stub.script(nil, nil, status.Error(codes.Unavailable, "manager down"))
	rs.renewAll()
	stub.script(nil, nil, nil)
	rs.renewAll()
	if got := stub.lastRenew(t).GetActiveLeaseId(); !sameIDs(got, []string{"lease-1"}) {
		t.Fatalf("active after a failed renewal = %v, want [lease-1]", got)
	}
}

// An evicted lease has its connection closed and is forgotten; the other
// connections are untouched.
func TestEvictedLeaseClosesItsConnection(t *testing.T) {
	stub := &activityStub{}
	rs := startActivityStub(t, stub)
	_, evicted := mustTrack(t, rs, "198.51.100.1") // lease-1
	_, kept := mustTrack(t, rs, "198.51.100.2")    // lease-2
	closedEvicted, closedKept := 0, 0
	evicted.OnEvict(func() { closedEvicted++ })
	kept.OnEvict(func() { closedKept++ })

	stub.script([]string{"lease-1"}, []string{"lease-1"}, nil)
	rs.renewAll()
	if closedEvicted != 1 || closedKept != 0 {
		t.Fatalf("closes: evicted=%d kept=%d, want 1 and 0", closedEvicted, closedKept)
	}
	if _, present := rs.snapshotLeases()["lease-1"]; present {
		t.Fatal("an evicted lease must be forgotten")
	}

	stub.script(nil, nil, nil)
	rs.renewAll()
	if got := stub.lastRenew(t).GetLeaseId(); !sameIDs(got, []string{"lease-2"}) {
		t.Fatalf("next renewal = %v, want only lease-2", got)
	}
}

// A lease that merely EXPIRED (not evicted) is forgotten as before — its
// connection is left alone. This is the existing behavior for a manager
// restart or a missed heartbeat, and it must not start closing connections.
func TestExpiredLeaseIsOnlyForgotten(t *testing.T) {
	stub := &activityStub{}
	rs := startActivityStub(t, stub)
	_, a := mustTrack(t, rs, "198.51.100.1")
	closes := 0
	a.OnEvict(func() { closes++ })

	stub.script([]string{"lease-1"}, nil, nil)
	rs.renewAll()
	if closes != 0 {
		t.Fatalf("an expired lease must not close its connection, closed %d", closes)
	}
	if _, present := rs.snapshotLeases()["lease-1"]; present {
		t.Fatal("an expired lease must be forgotten")
	}
}

// A connection that closed on its own is never closed again by a late
// eviction: release detaches its Activity.
func TestReleaseDetachesActivity(t *testing.T) {
	stub := &activityStub{}
	rs := startActivityStub(t, stub)
	release, a := mustTrack(t, rs, "198.51.100.1")
	closes := 0
	a.OnEvict(func() { closes++ })
	release()
	a.Evict()
	if closes != 0 {
		t.Fatalf("closer ran %d times after release, want 0", closes)
	}
}
