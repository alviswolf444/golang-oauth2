package main

import (
	"sync"

	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
)

// SafeTokenSource wraps an existing oauth2.TokenSource and ensures that
// concurrent calls to Token() do not trigger multiple refresh requests.
type SafeTokenSource struct {
	mu           sync.RWMutex
	existingSrc  oauth2.TokenSource
	requestGroup singleflight.Group
	cachedToken  *oauth2.Token
}

// NewSafeTokenSource creates a new SafeTokenSource.
func NewSafeTokenSource(t *oauth2.Token, src oauth2.TokenSource) *SafeTokenSource {
	return &SafeTokenSource{
		existingSrc: src,
		cachedToken: t,
	}
}

// Token returns a valid token. If the cached token is expired or invalid,
// it uses singleflight to ensure only one refresh request is in-flight.
func (s *SafeTokenSource) Token() (*oauth2.Token, error) {
	s.mu.RLock()
	tok := s.cachedToken
	s.mu.RUnlock()

	if tok != nil && tok.Valid() {
		return tok, nil
	}

	val, err, _ := s.requestGroup.Do("refresh_token", func() (interface{}, error) {
		s.mu.RLock()
		tok = s.cachedToken
		s.mu.RUnlock()
		if tok != nil && tok.Valid() {
			return tok, nil
		}

		t, err := s.existingSrc.Token()
		if err != nil {
			return nil, err
		}

		s.mu.Lock()
		s.cachedToken = t
		s.mu.Unlock()

		return t, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*oauth2.Token), nil
}
