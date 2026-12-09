package management

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"
)

// Errors returned by a Store.
var (
	ErrNotFound = errors.New("management: tunnel not found")
	ErrExists   = errors.New("management: tunnel already exists")
)

// Tunnel is the stored form of a tunnel, including its ports and endpoints.
type Tunnel struct {
	ID string
	// Instance is a random id fixed at creation. Tunnel access tokens carry it, so a
	// token stops working when its tunnel is deleted, even if the id is reused.
	Instance string
	Owner    string
	// HostIdentity, if set, is a user other than the owner that may serve the tunnel:
	// read it, obtain host tokens and register endpoints, but not change or delete it.
	// Stores fill it from their own data, such as a Tunnel resource's spec.host; the
	// management API never sets it.
	HostIdentity string
	Name         string
	Description  string
	Labels       []string
	Created      time.Time
	Ports        map[int]Port
	Endpoints    map[string]Endpoint
}

// Port is a port a tunnel forwards.
type Port struct {
	Number      int
	Name        string
	Description string
	Labels      []string
	Protocol    string
}

// Endpoint records a host that serves a tunnel.
type Endpoint struct {
	ID             string
	HostID         string
	ConnectionMode string
	HostPublicKeys []string
}

func (t Tunnel) clone() Tunnel {
	t.Labels = slices.Clone(t.Labels)
	t.Ports = maps.Clone(t.Ports)
	for number, port := range t.Ports {
		port.Labels = slices.Clone(port.Labels)
		t.Ports[number] = port
	}
	t.Endpoints = maps.Clone(t.Endpoints)
	for id, endpoint := range t.Endpoints {
		endpoint.HostPublicKeys = slices.Clone(endpoint.HostPublicKeys)
		t.Endpoints[id] = endpoint
	}
	return t
}

// Store persists tunnels. Implementations must be safe for concurrent use and must not
// share mutable state with the values they accept or return.
type Store interface {
	// Create stores a new tunnel and returns it as stored, or ErrExists if the id is
	// taken. A store may assign the instance and creation time itself.
	Create(ctx context.Context, tunnel Tunnel) (Tunnel, error)
	// Get returns ErrNotFound if there is no such tunnel.
	Get(ctx context.Context, id string) (Tunnel, error)
	// Update applies change to the stored tunnel atomically and returns the result.
	// If change returns an error nothing is stored and that error is returned.
	Update(ctx context.Context, id string, change func(*Tunnel) error) (Tunnel, error)
	// Delete returns ErrNotFound if there is no such tunnel.
	Delete(ctx context.Context, id string) error
	// ListByOwner returns the owner's tunnels ordered by id.
	ListByOwner(ctx context.Context, owner string) ([]Tunnel, error)
}

// MemoryStore keeps tunnels in memory. Everything is lost when the process exits.
type MemoryStore struct {
	mu      sync.Mutex
	tunnels map[string]Tunnel
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{tunnels: make(map[string]Tunnel)}
}

func (s *MemoryStore) Create(_ context.Context, tunnel Tunnel) (Tunnel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tunnels[tunnel.ID]; exists {
		return Tunnel{}, ErrExists
	}
	s.tunnels[tunnel.ID] = tunnel.clone()
	return tunnel.clone(), nil
}

func (s *MemoryStore) Get(_ context.Context, id string) (Tunnel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tunnel, ok := s.tunnels[id]
	if !ok {
		return Tunnel{}, ErrNotFound
	}
	return tunnel.clone(), nil
}

func (s *MemoryStore) Update(_ context.Context, id string, change func(*Tunnel) error) (Tunnel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.tunnels[id]
	if !ok {
		return Tunnel{}, ErrNotFound
	}
	// Work on a copy so a failed change leaves the stored tunnel untouched.
	updated := stored.clone()
	if err := change(&updated); err != nil {
		return Tunnel{}, err
	}
	updated.ID, updated.Instance, updated.HostIdentity = id, stored.Instance, stored.HostIdentity
	s.tunnels[id] = updated.clone()
	return updated, nil
}

func (s *MemoryStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tunnels[id]; !ok {
		return ErrNotFound
	}
	delete(s.tunnels, id)
	return nil
}

func (s *MemoryStore) ListByOwner(_ context.Context, owner string) ([]Tunnel, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var owned []Tunnel
	for _, tunnel := range s.tunnels {
		if tunnel.Owner == owner {
			owned = append(owned, tunnel.clone())
		}
	}
	slices.SortFunc(owned, func(a, b Tunnel) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return owned, nil
}
