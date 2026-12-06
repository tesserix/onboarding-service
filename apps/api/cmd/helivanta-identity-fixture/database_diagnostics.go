//go:build identityfixture

package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fixtureDatabaseTracer struct{ log *slog.Logger }

var fixtureSQLState = regexp.MustCompile(`^[0-9A-Z]{5}$`)

func (t fixtureDatabaseTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (t fixtureDatabaseTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	t.failure(ctx, "query", data.Err)
}
func (t fixtureDatabaseTracer) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	return ctx
}
func (t fixtureDatabaseTracer) TraceAcquireEnd(ctx context.Context, _ *pgxpool.Pool, data pgxpool.TraceAcquireEndData) {
	t.failure(ctx, "acquire", data.Err)
}

func (t fixtureDatabaseTracer) failure(ctx context.Context, stage string, err error) {
	if t.log == nil || err == nil || ctx.Err() != nil || errors.Is(err, pgx.ErrNoRows) {
		return
	}
	cause, state := "other", ""
	var postgres *pgconn.PgError
	var network net.Error
	switch {
	case errors.As(err, &postgres):
		cause, state = "postgres", postgres.Code
		if !fixtureSQLState.MatchString(state) {
			state = "other"
		}
	case errors.Is(err, context.Canceled):
		cause = "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		cause = "deadline"
	case pgconn.SafeToRetry(err):
		cause = "retry_safe"
	case errors.As(err, &network):
		cause = "network"
	}
	// Never include SQL, arguments, connection settings, identities or the error text.
	t.log.ErrorContext(ctx, "fixture database operation unavailable", "stage", stage, "cause", cause, "sqlstate", state)
}
