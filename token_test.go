package main

import (
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

type mockTokenSource struct {
	mu            sync.Mutex
	calls         int
	tokenToReturn *oauth2.Token
	errToReturn   error
}

func (m *mockTokenSource) Token() (*oauth2.Token, error) {
	m.mu.Lock()
	m.calls++
	m.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if m.errToReturn != nil {
		return nil, m.errToReturn
	}
	return m.tokenToReturn, nil
}

func TestSafeTokenSource_Concurrent(t *testing.T) {
	newToken := &oauth2.Token{
		AccessToken:  "new-access-token",
		TokenType:    "Bearer",
		RefreshToken: "new-refresh-token",
		Expiry:       time.Now().Add(1 * time.Hour),
	}
	mock := &mockTokenSource{
		tokenToReturn: newToken,
	}

	expiredToken := &oauth2.Token{
		AccessToken:  "old-access-token",
		TokenType:    "Bearer",
		RefreshToken: "old-refresh-token",
		Expiry:       time.Now().Add(-1 * time.Hour),
	}

	safeSrc := NewSafeTokenSource(expiredToken, mock)

	var wg sync.WaitGroup
	numGoroutines := 20
	results := make([]*oauth2.Token, numGoroutines)
	errs := make([]error, numGoroutines)

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			tok, err := safeSrc.Token()
			results[idx] = tok
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	mock.mu.Lock()
	calls := mock.calls
	mock.mu.Unlock()
	if calls != 1 {
		t.Errorf("expected mock to be called exactly once, got %d", calls)
	}

	for i := 0; i < numGoroutines; i++ {
		if errs[i] != nil {
			t.Errorf("goroutine %d got error: %v", i, errs[i])
		}
		if results[i] == nil || results[i].AccessToken != "new-access-token" {
			t.Errorf("goroutine %d got unexpected token: %v", i, results[i])
		}
	}
}

func TestSafeTokenSource_ErrorPropagation(t *testing.T) {
	expectedErr := errors.New("refresh failed")
	mock := &mockTokenSource{
		errToReturn: expectedErr,
	}
	expiredToken := &oauth2.Token{
		Expiry: time.Now().Add(-1 * time.Hour),
	}
	safeSrc := NewSafeTokenSource(expiredToken, mock)

	var wg sync.WaitGroup
	numGoroutines := 10
	errs := make([]error, numGoroutines)

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(idx int) {
			defer wg.Done()
			_, err := safeSrc.Token()
			errs[idx] = err
		}(i)
	}
	wg.Wait()

	mock.mu.Lock()
	calls := mock.calls
	mock.mu.Unlock()
	if calls != 1 {
		t.Errorf("expected mock to be called exactly once, got %d", calls)
	}

	for i := 0; i < numGoroutines; i++ {
		if errs[i] != expectedErr {
			t.Errorf("goroutine %d expected error %v, got %v", i, expectedErr, errs[i])
		}
	}
}
