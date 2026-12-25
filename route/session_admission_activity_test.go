package route

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/sessionadmission"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// trackingGateStub implements both admissionGate and trackingAdmissionGate,
// recording which one the router called.
type trackingGateStub struct {
	admit    bool
	activity *sessionadmission.Activity
	plain    int
	tracked  int
}

func (g *trackingGateStub) Admit(context.Context, adapter.InboundContext) (func(), sessionadmission.AdmissionResult) {
	g.plain++
	return func() {}, sessionadmission.AdmissionResult{Admit: g.admit, Reason: sessionadmission.ReasonAdmitted}
}

func (g *trackingGateStub) AdmitTracked(context.Context, adapter.InboundContext) (func(), *sessionadmission.Activity, sessionadmission.AdmissionResult) {
	g.tracked++
	if !g.admit {
		return func() {}, nil, sessionadmission.AdmissionResult{Admit: false, Reason: sessionadmission.ReasonDeviceLimit}
	}
	return func() {}, g.activity, sessionadmission.AdmissionResult{Admit: true, Reason: sessionadmission.ReasonAdmitted}
}

// plainGateStub implements only admissionGate.
type plainGateStub struct{}

func (plainGateStub) Admit(context.Context, adapter.InboundContext) (func(), sessionadmission.AdmissionResult) {
	return func() {}, sessionadmission.AdmissionResult{Admit: true, Reason: sessionadmission.ReasonAdmitted}
}

var (
	_ trackingAdmissionGate = (*trackingGateStub)(nil)
	_ trackingAdmissionGate = (*sessionadmission.Gate)(nil)
)

func TestAdmitConnectionPrefersTrackedAdmission(t *testing.T) {
	activity := sessionadmission.NewActivity()
	gate := &trackingGateStub{admit: true, activity: activity}
	r := nopRouter(gate)
	_, got, ok := r.admitConnection(context.Background(), &fakeStreamConn{}, adapter.InboundContext{User: "u"}, nil)
	if !ok || got != activity || gate.tracked != 1 || gate.plain != 0 {
		t.Fatalf("ok=%v activity=%v tracked=%d plain=%d", ok, got, gate.tracked, gate.plain)
	}
}

func TestAdmitConnectionWithoutTrackingGate(t *testing.T) {
	r := nopRouter(plainGateStub{})
	_, activity, ok := r.admitConnection(context.Background(), &fakeStreamConn{}, adapter.InboundContext{User: "u"}, nil)
	if !ok || activity != nil {
		t.Fatalf("ok=%v activity=%v, want admitted with no Activity", ok, activity)
	}
}

func TestAdmitConnectionTrackedRejectClosesConn(t *testing.T) {
	conn := &fakeStreamConn{}
	r := nopRouter(&trackingGateStub{admit: false})
	_, activity, ok := r.admitConnection(context.Background(), conn, adapter.InboundContext{User: "u"}, nil)
	if ok || activity != nil || conn.Closes() != 1 {
		t.Fatalf("ok=%v activity=%v closes=%d, want rejected and closed", ok, activity, conn.Closes())
	}
}

// Reads and writes through the wrapped stream mark the Activity; an eviction
// closes the underlying connection.
func TestTrackConnActivity(t *testing.T) {
	inner := &fakeStreamConn{}
	activity := sessionadmission.NewActivity()
	conn := trackConnActivity(inner, activity)
	if activity.TakeActive() {
		t.Fatal("wrapping alone is not traffic")
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if !activity.TakeActive() || inner.Writes() != 5 {
		t.Fatalf("a write must reach the connection and mark activity (writes=%d)", inner.Writes())
	}
	activity.Evict()
	if inner.Closes() != 1 {
		t.Fatalf("eviction must close the connection, closes=%d", inner.Closes())
	}
}

// readerConn returns data on Read, so a read through the wrapper is traffic.
type readerConn struct{ fakeStreamConn }

func (c *readerConn) Read(b []byte) (int, error) { return copy(b, "data"), nil }

func TestTrackConnActivityCountsReads(t *testing.T) {
	activity := sessionadmission.NewActivity()
	conn := trackConnActivity(&readerConn{}, activity)
	if _, err := conn.Read(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	if !activity.TakeActive() {
		t.Fatal("a read must mark activity")
	}
}

func TestTrackConnActivityNilIsPassthrough(t *testing.T) {
	inner := &fakeStreamConn{}
	if got := trackConnActivity(inner, nil); got != net.Conn(inner) {
		t.Fatal("no Activity: the connection must be returned unchanged")
	}
	var pc N.PacketConn = &fakePacketConn{}
	if got := trackPacketConnActivity(pc, nil); got != pc {
		t.Fatal("no Activity: the packet connection must be returned unchanged")
	}
}

func TestTrackPacketConnActivity(t *testing.T) {
	inner := &fakePacketConn{}
	activity := sessionadmission.NewActivity()
	conn := trackPacketConnActivity(inner, activity)
	if err := conn.WritePacket(buf.As([]byte("ping")), M.Socksaddr{}); err != nil {
		t.Fatal(err)
	}
	if !activity.TakeActive() || inner.Writes() != 4 {
		t.Fatalf("a packet write must reach the connection and mark activity (writes=%d)", inner.Writes())
	}
	activity.Evict()
	if inner.Closes() != 1 {
		t.Fatalf("eviction must close the packet connection, closes=%d", inner.Closes())
	}
}
