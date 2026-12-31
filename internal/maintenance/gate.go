package maintenance

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

var gate sync.RWMutex
var active atomic.Bool

func Active() bool { return active.Load() }
func Begin() (func(), error) {
	if !gate.TryLock() {
		return nil, errors.New("the instance still has execution or write operations; pause the task and retry")
	}
	active.Store(true)
	return func() { active.Store(false); gate.Unlock() }, nil
}
func Lease(ctx context.Context) (context.Context, func(), error) {
	if !gate.TryRLock() {
		return ctx, nil, errors.New("instance is backing up or migrating; try again later")
	}
	return ctx, gate.RUnlock, nil
}
