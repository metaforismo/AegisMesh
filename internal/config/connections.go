package config

import "fmt"

// Connection admission bounds (ADR-0028). Every sensor kind has a global cap
// and a per-source cap so one peer cannot hold every slot; zero selects the
// kind default. Sources are IPv4 addresses or IPv6 /64 prefixes.
const (
	DefaultSSHMaxConnections           = 128
	DefaultSSHMaxConnectionsPerSource  = 16
	DefaultTCPMaxConnections           = 256
	DefaultTCPMaxConnectionsPerSource  = 32
	DefaultHTTPMaxConnections          = 512
	DefaultHTTPMaxConnectionsPerSource = 64
	MaxSSHConnections                  = 1024
	MaxSensorConnections               = 4096
)

// ConnectionLimits returns the effective global and per-source caps for s,
// applying kind defaults to zero values (programmatic configs included).
func ConnectionLimits(s Sensor) (max, perSource int) {
	defMax, defPer := DefaultHTTPMaxConnections, DefaultHTTPMaxConnectionsPerSource
	switch s.Kind {
	case SensorKindSSH:
		defMax, defPer = DefaultSSHMaxConnections, DefaultSSHMaxConnectionsPerSource
	case SensorKindTCP:
		defMax, defPer = DefaultTCPMaxConnections, DefaultTCPMaxConnectionsPerSource
	}
	max, perSource = s.MaxConnections, s.MaxConnectionsPerSource
	if max <= 0 {
		max = defMax
	}
	if perSource <= 0 {
		perSource = defPer
	}
	if perSource > max {
		perSource = max
	}
	return max, perSource
}

func validateConnections(s *Sensor) error {
	hard := MaxSensorConnections
	if s.Kind == SensorKindSSH {
		hard = MaxSSHConnections
	}
	if s.MaxConnections < 0 || s.MaxConnections > hard {
		return fmt.Errorf("max_connections %d must be within 1..%d (0 selects the default)", s.MaxConnections, hard)
	}
	if s.MaxConnectionsPerSource < 0 || s.MaxConnectionsPerSource > hard {
		return fmt.Errorf("max_connections_per_source %d must be within 1..%d (0 selects the default)", s.MaxConnectionsPerSource, hard)
	}
	max, _ := ConnectionLimits(*s)
	if s.MaxConnectionsPerSource > max {
		return fmt.Errorf("max_connections_per_source %d exceeds max_connections %d", s.MaxConnectionsPerSource, max)
	}
	return nil
}
