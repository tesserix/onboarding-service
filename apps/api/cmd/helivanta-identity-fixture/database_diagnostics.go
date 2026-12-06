//go:build identityfixture

package main

import (
	"context"
	"github.com/jackc/pgx/v5"
	"log/slog"
)

type fixtureDatabaseTracer struct{ log *slog.Logger }

func (t fixtureDatabaseTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (t fixtureDatabaseTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
