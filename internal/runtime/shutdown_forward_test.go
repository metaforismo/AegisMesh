package runtime

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Events stored just before shutdown must still reach the hub: the agent
// drains its forward queue after the bus, instead of closing first.
func TestShutdownForwardsLastQueuedEvidence(t *testing.T) {
	hubConfig := consoleConfig(t)
	hubConfig.Fleet.Hub.Enabled = true
	hubConfig.Fleet.Hub.Listen = "127.0.0.1:0"
	hubConfig.Fleet.Hub.AcceptEvidence.Enabled = true
	hubSystem, _ := consoleSystem(t, hubConfig)
	token, err := hubSystem.fleetHub.Mint(0, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t)
	cfg.Sensors = cfg.Sensors[:1]
	cfg.Fleet.Agent.Enabled = true
	cfg.Fleet.Agent.ForwardEvidence.Enabled = true
	cfg.Fleet.Agent.HubURL = "http://" + hubSystem.FleetStatus().Hub.Listen
	cfg.Fleet.Agent.EnrollmentTokenEnv = "AEGISMESH_SHUTDOWN_FORWARD_TOKEN"
	t.Setenv(cfg.Fleet.Agent.EnrollmentTokenEnv, token.Token)
	system, err := Build(cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := system.StartDryRun(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := system.fleetAgent.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + system.ConsoleSensors()[0].Listen + "/last-before-shutdown")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for system.FleetStatus().Agent.Forwarding.QueuedEvents == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if hubSystem.index.Stats().Events != 0 {
		t.Fatal("precondition: nothing forwarded yet")
	}
	system.Stop(context.Background()) // no explicit ForwardStep
	if got := hubSystem.index.Stats().Events; got != 1 {
		t.Fatalf("hub received %d events after agent shutdown, want 1", got)
	}
}
