package proxy

import (
	"context"
	"github.com/NolanCotter/gatepass/internal/state"
)

type Change struct{ Description string }
type Result struct{ ResourceID string }
type Provider interface {
	ID() string
	PlanCreate(context.Context, state.Share, state.Service) ([]Change, error)
	ApplyCreate(context.Context, state.Share, state.Service) (Result, error)
	Verify(context.Context, state.Share) error
	ApplyRemove(context.Context, state.Share) error
}
