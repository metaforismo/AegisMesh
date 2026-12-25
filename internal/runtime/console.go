package runtime

import (
	"context"
	"fmt"
	"time"

	"github.com/metaforismo/aegismesh/internal/console"
	"github.com/metaforismo/aegismesh/internal/console/tenant"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/consoleui"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
	"github.com/metaforismo/aegismesh/internal/storage"
	"github.com/metaforismo/aegismesh/internal/version"
)

func (s *System) buildConsole() error {
	index, err := evidenceindex.New(s.cfg.Console.IndexMaxEvents, s.meter)
	if err != nil {
		return err
	}

	s.index = index
	s.tenantIndexes = map[string]*evidenceindex.Index{}
	for _, name := range tenant.Names(s.cfg.Console.Tenants) {
		partition := index
		if name != s.localTenant() {
			partition, err = evidenceindex.New(s.cfg.Console.IndexMaxEvents, s.meter)
			if err != nil {
				return err
			}
		}
		s.tenantIndexes[name] = partition
	}
	if s.fleetHub != nil {
		for name, partition := range s.tenantIndexes {
			registry := s.fleetHub.ForTenant(name)
			partition.SetNodeNames(func(id string) string {
				node, err := registry.Node(id)
				if err != nil {
					return ""
				}
				return node.Name
			})
			if registry.EvidenceEnabled() {
				partition.SetHistory("unavailable")
			}
		}
	}
	if err := s.openMemories(); err != nil {
		return err
	}
	if s.evidenceEncrypted() {
		index.SetHistory("unavailable")
	} else {
		corrupt := false
		memory := s.memories[s.localTenant()]
		err = s.store.Reader().ForEachPlain(func(envelope event.Envelope, at storage.Position, ok bool) {
			if !ok || envelope.Validate() != nil || envelope.VerifyIntegrity() != nil || !evidenceindex.ValidID(envelope.ID) {
				corrupt = true
				memory.Skip(visitormemory.Position(at), true)
				return
			}
			if summary, added := index.Insert(envelope, ""); added {
				memory.Replay(summary, visitormemory.Position(at))
			} else {
				memory.Skip(visitormemory.Position(at), false)
			}
		})
		if err != nil {
			return fmt.Errorf("console: evidence backfill: %w", err)
		}
		if corrupt {
			index.SetHistory("unavailable")
		}
	}
	for _, memory := range s.memories {
		memory.Ready(time.Now())
	}

	rules := []console.Rule{}
	for _, rule := range rulecatalog.All() {
		enabled := s.cfg.Detection.IsEnabled()
		disabled := s.cfg.Detection.DisabledRules
		if rule.Family == rulecatalog.FamilyCorrelation {
			enabled = s.cfg.Correlation.IsEnabled()
			disabled = s.cfg.Correlation.DisabledRules
		}
		for _, id := range disabled {
			if rule.ID == id {
				enabled = false
			}
		}
		rules = append(rules, console.Rule{
			ID:          rule.ID,
			Frameworks:  rule.Frameworks,
			Family:      rule.Family,
			Title:       rule.Summary,
			Description: rule.Description,
			Guidance:    rule.Guidance,
			ObserveOnly: rule.ObserveOnly,
			Severity:    rule.Severity,
			Enabled:     enabled,
		})
	}

	decoys, markers := console.DecoyCatalog(s.cfg)
	facts := console.PostureFacts(s.cfg)
	server, err := console.New(console.Options{
		Posture:       &facts,
		Decoys:        decoys,
		Honeytokens:   markers,
		Config:        s.cfg.Console,
		TenantIndexes: s.tenantIndexes,
		Memories:      s.memories,
		OIDCSecret:    s.cfg.ResolveOIDCSecret,
		FleetHub:      s.fleetHub,
		FleetStatus:   s.FleetStatus,
		Security:      s.cfg.Security,
		StateDir:      s.cfg.ConsoleStateDir(),
		Index:         index,
		Runtime:       s,
		Rules:         rules,
		Meter:         s.meter,
		UI:            consoleui.FS(),
		Sources:       s.cfg.Sources,
		Logger:        s.log,

		EvidenceEncrypted: s.evidenceEncrypted(),
		EvidenceScan:      s.scanEvidence,
		EvidenceStored:    s.storedEvidence,
		EvidenceFind:      s.findEvidence,
		EvidenceRoom:      s.evidenceRoom,
	})
	if err != nil {
		return err
	}

	s.consoleSrv = server
	return nil
}

func (s *System) evidenceEncrypted() bool {
	return s.cfg.Storage.Encryption != nil && s.cfg.Storage.Encryption.Enabled
}

// localTenant is the tenant of this node's own evidence. A configuration built
// in code may leave it, and the list of tenants, to the default.
func (s *System) localTenant() string { return tenant.Local(s.cfg.Console.LocalTenant) }

// openMemories opens each tenant's visitor memory before stored evidence is
// read, so that events counted before the restart are recognised.
func (s *System) openMemories() error {
	names := tenant.Names(s.cfg.Console.Tenants)
	paths, err := tenant.Prepare(s.cfg.ConsoleStateDir(), names)
	if err != nil {
		return err
	}
	days := s.cfg.VisitorMemoryDays()
	reason := ""
	switch {
	case days == 0:
		reason = visitormemory.ReasonDisabled
	case s.evidenceEncrypted():
		// The summary would be plaintext, for local and forwarded events alike.
		reason = visitormemory.ReasonEncryption
	}
	s.memories = map[string]*visitormemory.Memory{}
	for _, name := range names {
		opts := visitormemory.Options{
			Tenant: name, MaxAge: time.Duration(days) * 24 * time.Hour, Unsaved: reason, Room: s.evidenceRoom, Log: s.log,
			Events: s.tenantIndexes[name].SourceEvents,
		}
		if s.fleetHub != nil {
			opts.ForwardedAt = s.fleetHub.ForTenant(name).EvidenceModified()
		}
		if name == s.localTenant() {
			opts.Flush = s.store.Flush
		}
		s.memories[name] = visitormemory.Open(paths[name], opts)
	}
	return nil
}

// scanEvidence visits every stored local event that passes validation. It is
// incomplete when part of the store could not be read, encrypted history included.
func (s *System) scanEvidence(visit func(event.Envelope)) (bool, error) {
	complete := !s.evidenceEncrypted()
	if !complete {
		return false, nil
	}
	err := s.store.Reader().ForEach(func(envelope event.Envelope) error {
		if envelope.Validate() != nil || envelope.VerifyIntegrity() != nil {
			complete = false
			return nil
		}
		visit(envelope)
		return nil
	}, func(string, error) { complete = false })
	return complete && err == nil, err
}

// storedEvidence confirms that one event is still in a plaintext segment. With
// encrypted evidence the runtime cannot read history, so nothing is confirmed.
// The newest events may still be in the store's write buffer, which is not
// storage yet, so it is written out first.
func (s *System) storedEvidence(id string, at time.Time) (event.Envelope, bool) {
	if s.store.Flush() != nil {
		return event.Envelope{}, false
	}
	return s.store.Reader().FindPlain(id, at)
}

// findEvidence is storedEvidence for many events in one pass over the segments.
func (s *System) findEvidence(ctx context.Context, wanted map[string]time.Time) (map[string]event.Envelope, bool) {
	flushed := s.store.Flush() == nil
	found, complete := s.store.Reader().FindAllPlain(ctx, wanted)
	return found, complete && (flushed || len(found) == len(wanted))
}

// evidenceRoom reports whether the console may write n more bytes of evidence
// copies without crossing storage.min_free_bytes on its own file system.
func (s *System) evidenceRoom(n int64) bool {
	min := s.cfg.Storage.MinFreeBytes
	if min <= 0 || s.freeBytes == nil {
		return true
	}
	if s.diskLow.Load() {
		return false
	}
	free, err := s.freeBytes(s.cfg.ConsoleStateDir())
	return err != nil || free >= uint64(min)+uint64(max(n, 0)) // unknown is not low
}

// ConsoleAddr returns the bound console authority while the console is enabled and running.
func (s *System) ConsoleAddr() (string, error) {
	if s.consoleSrv == nil || s.stopped.Load() {
		return "", fmt.Errorf("%w: console disabled or stopped", errRuntime)
	}

	return s.consoleSrv.Addr(), nil
}

// ConsoleNode returns runtime values and bounded storage metadata without reading evidence.
func (s *System) ConsoleNode() (console.Node, error) {
	status := s.Status()
	buildVersion := version.Get()
	node := console.Node{
		Instance: s.cfg.Runtime.InstanceName,
		Version: console.NodeVersion{
			Version: buildVersion.Version,
			Commit:  buildVersion.Commit,
			Go:      buildVersion.GoVersion,
		},
		StartedAt:     s.builtAt.UTC().Format(time.RFC3339Nano),
		UptimeSeconds: int64(time.Since(s.builtAt) / time.Second),
		Healthy:       !s.stopped.Load() && status.SensorsStarted == status.SensorsWanted && status.StoreHealthy && !status.DiskLow,
		Sensors: console.NodeSensors{
			Wanted:  status.SensorsWanted,
			Started: status.SensorsStarted,
		},
		Bus: console.NodeBus{DroppedEvents: status.DroppedEvents, DroppedByClass: console.NodeBusDrops{
			Low: status.DroppedLow, HighValue: status.DroppedHighValue, Shed: status.DroppedShed,
		}},
		Storage: console.NodeStorage{
			Encrypted: s.cfg.Storage.Encryption != nil && s.cfg.Storage.Encryption.Enabled,
			Healthy:   status.StoreHealthy,
			DiskLow:   status.DiskLow,
			Retention: console.Retention{
				MaxEvents:  s.cfg.Storage.Retention.MaxEvents,
				MaxAgeDays: s.cfg.Storage.Retention.MaxAgeDays,
			},
		},
	}

	metadata, err := s.store.SnapshotMetadata(storage.MaxMetadataEntries)
	if err != nil {
		return console.Node{}, err
	}

	node.Storage.Segments = metadata.Segments
	node.Storage.Bytes = metadata.Bytes
	return node, nil
}

// ConsoleSensors returns configured sensors with their current listener and health snapshots.
func (s *System) ConsoleSensors() []console.Sensor {
	sensors := make([]console.Sensor, 0, len(s.sensors))
	started := int(s.started.Load())
	for i, sensor := range s.sensors {
		cfg := s.cfg.Sensors[i]
		state := "stopped"
		listen := cfg.Listen
		if i < started && !s.stopped.Load() {
			state = "running"
			if health, ok := sensor.(healthProvider); ok && !health.Healthy() {
				state = "failed"
			}
			if address, ok := sensor.(addrProvider); ok {
				listen = address.Addr()
			}
		}
		sensors = append(sensors, console.Sensor{
			ID:               cfg.ID,
			Kind:             cfg.Kind,
			Listen:           listen,
			State:            state,
			ProcessIsolation: cfg.ProcessIsolation,
		})
	}

	return sensors
}
