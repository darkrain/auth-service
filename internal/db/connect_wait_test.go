package db

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestConnectWaitingRetriesUntilTheDatabaseAnswers(t *testing.T) {
	calls := 0
	pool, err := connectWaiting(context.Background(), func() (*sql.DB, error) {
		calls++
		if calls < 3 {
			return nil, errors.New("connection refused")
		}
		return &sql.DB{}, nil
	}, time.Second, time.Millisecond, nil)
	if err != nil || pool == nil || calls != 3 {
		t.Fatalf("pool=%v err=%v calls=%d, want a pool on the third attempt", pool, err, calls)
	}
}

func TestConnectWaitingGivesUpAfterTheWait(t *testing.T) {
	calls := 0
	_, err := connectWaiting(context.Background(), func() (*sql.DB, error) {
		calls++
		return nil, errors.New("connection refused")
	}, 20*time.Millisecond, 5*time.Millisecond, nil)
	if err == nil || calls < 2 {
		t.Fatalf("err=%v calls=%d, want an error after several attempts", err, calls)
	}
}

func TestConnectWaitingWithoutAWaitTriesOnce(t *testing.T) {
	calls := 0
	_, err := connectWaiting(context.Background(), func() (*sql.DB, error) {
		calls++
		return nil, errors.New("connection refused")
	}, 0, time.Millisecond, nil)
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d, want one attempt", err, calls)
	}
}
