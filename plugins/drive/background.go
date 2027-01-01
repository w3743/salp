package drive

import (
	"context"
	"errors"
	"strings"
	"time"
)

// DefaultSyncInterval is used when StartPeriodicSync is given a non-positive
// interval.
const DefaultSyncInterval = 30 * time.Second

// SyncGroupFromPeers dials the online same-group peers through the installed
// peerStream, merges their file tables into the local index (LWW + deletion
// tombstones) and returns the aggregated merge statistics. At least one peer
// must answer, otherwise an error is returned. This is the single code path
// behind both the manual /api/refresh entry and the background loop.
func (s *Service) SyncGroupFromPeers(ctx context.Context, groupID string) (MergeStats, error) {
	var total MergeStats
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return total, errors.New("drive: group_id required")
	}
	groupID = normalizeGroupID(groupID)
	s.mu.RLock()
	peerStream := s.peerStream
	s.mu.RUnlock()
	if peerStream == nil {
		return total, errors.New("drive: no peer connection configured")
	}
	sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conns, done, err := peerStream(sctx, groupID)
	if err != nil {
		return total, err
	}
	defer done()
	anySucceeded := false
	for _, conn := range conns {
		st, serr := s.SyncFileTableStats(conn, groupID)
		if serr != nil {
			continue
		}
		anySucceeded = true
		total.Add(st)
	}
	if !anySucceeded {
		return total, errors.New("drive: no peer answered the group file table")
	}
	return total, nil
}

// StartPeriodicSync starts (or restarts) the background file-table sync loop.
// Every interval it asks groups for the current group ids and merges each
// group's remote table through SyncGroupFromPeers. The loop stops when
// StopPeriodicSync is called or the service is discarded. interval <= 0 uses
// DefaultSyncInterval; a nil groups function makes the loop a no-op.
func (s *Service) StartPeriodicSync(interval time.Duration, groups func() []string) {
	if interval <= 0 {
		interval = DefaultSyncInterval
	}
	s.StopPeriodicSync()
	if groups == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.mu.Lock()
	s.syncCancel = cancel
	s.syncDone = done
	s.syncGroups = groups
	s.mu.Unlock()
	go func() {
		defer close(done)
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				s.syncOnce(ctx)
				timer.Reset(interval)
			}
		}
	}()
}

// StopPeriodicSync stops the background sync loop and waits (bounded) for the
// current iteration to notice the cancellation.
func (s *Service) StopPeriodicSync() {
	s.mu.Lock()
	cancel := s.syncCancel
	done := s.syncDone
	s.syncCancel = nil
	s.syncDone = nil
	s.syncGroups = nil
	s.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

// syncOnce merges every group reported by the group lister. Failures for one
// group never prevent the remaining groups from being synced; errors are
// intentionally not surfaced to the UI because the next tick retries.
func (s *Service) syncOnce(ctx context.Context) {
	s.mu.RLock()
	groups := s.syncGroups
	s.mu.RUnlock()
	if groups == nil {
		return
	}
	seen := make(map[string]bool)
	for _, raw := range groups() {
		g := normalizeGroupID(raw)
		if seen[g] || ctx.Err() != nil {
			continue
		}
		seen[g] = true
		gctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		_, _ = s.SyncGroupFromPeers(gctx, g)
		cancel()
	}
}
