//go:build identityfixture

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type retrySafeFixtureError struct{}

func (retrySafeFixtureError) Error() string     { return "PRIVATE-FIXTURE-PAYLOAD" }
func (retrySafeFixtureError) SafeToRetry() bool { return true }

func TestFixtureDatabaseFailureLogsOnlySafeClassification(t *testing.T) {
	for _, stage := range []string{"query", "acquire"} {
		t.Run(stage, func(t *testing.T) {
			for _, tc := range []struct {
				name         string
				err          error
				cause, state string
			}{
				{"postgres capacity", &pgconn.PgError{Code: "53300", Message: "PRIVATE-FIXTURE-PAYLOAD", Detail: "PRIVATE-FIXTURE-PAYLOAD", InternalQuery: "PRIVATE-FIXTURE-PAYLOAD"}, "postgres", "53300"},
				{"wrapped postgres", fmt.Errorf("PRIVATE-FIXTURE-PAYLOAD: %w", &pgconn.PgError{Code: "42501", Message: "PRIVATE-FIXTURE-PAYLOAD"}), "postgres", "42501"},
				{"invalid sqlstate", &pgconn.PgError{Code: "PRIVATE-FIXTURE-PAYLOAD"}, "postgres", "other"},
				{"query cancellation", fmt.Errorf("PRIVATE-FIXTURE-PAYLOAD: %w", context.Canceled), "cancelled", ""},
				{"query deadline", fmt.Errorf("PRIVATE-FIXTURE-PAYLOAD: %w", context.DeadlineExceeded), "deadline", ""},
				{"connection safe failure", retrySafeFixtureError{}, "retry_safe", ""},
				{"network failure", &net.DNSError{Name: "PRIVATE-FIXTURE-PAYLOAD", Err: "PRIVATE-FIXTURE-PAYLOAD"}, "network", ""},
				{"unknown failure", errors.New("PRIVATE-FIXTURE-PAYLOAD"), "other", ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var output bytes.Buffer
					tracer := fixtureDatabaseTracer{log: slog.New(slog.NewJSONHandler(&output, nil))}
					ctx := tracer.TraceQueryStart(t.Context(), nil, pgx.TraceQueryStartData{SQL: "PRIVATE-FIXTURE-PAYLOAD", Args: []any{"PRIVATE-FIXTURE-PAYLOAD"}})
					if stage == "query" {
						tracer.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: tc.err})
					} else {
						ctx = tracer.TraceAcquireStart(ctx, nil, pgxpool.TraceAcquireStartData{})
						tracer.TraceAcquireEnd(ctx, nil, pgxpool.TraceAcquireEndData{Err: tc.err})
					}
					if output.Len() == 0 {
						t.Fatal("missing safe database failure diagnostic")
					}
					var event map[string]any
					if err := json.Unmarshal(output.Bytes(), &event); err != nil {
						t.Fatal(err)
					}
					if event["msg"] != "fixture database operation unavailable" || event["stage"] != stage || event["cause"] != tc.cause || event["sqlstate"] != tc.state {
						t.Fatal("incorrect safe error classification")
					}
					allowed := map[string]bool{"time": true, "level": true, "msg": true, "cause": true, "sqlstate": true, "stage": true}
					for key := range event {
						if !allowed[key] {
							t.Fatalf("unapproved diagnostic field: %s", key)
						}
					}
					if strings.Contains(output.String(), "PRIVATE-FIXTURE-PAYLOAD") {
						t.Fatal("diagnostic disclosed private input")
					}
				})
			}
		})
	}
}

func TestFixtureDatabaseTracerDoesNotLogSuccessMissingRowsOrAbandonedRequests(t *testing.T) {
	for _, name := range []string{"success", "missing row", "cancelled caller", "expired caller"} {
		t.Run(name, func(t *testing.T) {
			var output bytes.Buffer
			tracer := fixtureDatabaseTracer{log: slog.New(slog.NewJSONHandler(&output, nil))}
			ctx := t.Context()
			err := errors.New("PRIVATE-FIXTURE-PAYLOAD")
			switch name {
			case "success":
				err = nil
			case "missing row":
				err = pgx.ErrNoRows
			case "cancelled caller":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "expired caller":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			}
			tracer.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: err})
			if output.Len() != 0 {
				t.Fatal("ordinary or abandoned request produced failure diagnostics")
			}
		})
	}
}
