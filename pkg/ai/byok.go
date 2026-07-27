package ai

import (
	"fmt"
	"sync"
)

// BYOKManager はテナント別のAnalyzerを管理する。
type BYOKManager struct {
	mu        sync.RWMutex
	analyzers map[string]Analyzer // tenantID -> Analyzer
	factory   AnalyzerFactory
	provider  Provider
	opts      []Option
}

// AnalyzerFactory はAPIキーからAnalyzerを生成する関数。
type AnalyzerFactory func(apiKey string) (Analyzer, error)

// NewBYOKManager は新しいBYOKManagerを生成する。
func NewBYOKManager(provider Provider, opts ...Option) *BYOKManager {
	return &BYOKManager{
		analyzers: make(map[string]Analyzer),
		provider:  provider,
		opts:      opts,
		factory: func(apiKey string) (Analyzer, error) {
			return NewAnalyzer(provider, apiKey, opts...)
		},
	}
}

// SetFactory はAnalyzer生成関数をカスタマイズする（テスト用）。
func (b *BYOKManager) SetFactory(f AnalyzerFactory) {
	b.mu.Lock()
	b.factory = f
	b.mu.Unlock()
}

// RegisterKey はテナントのAPIキーを登録する。
func (b *BYOKManager) RegisterKey(tenantID, apiKey string) error {
	b.mu.RLock()
	factory := b.factory
	b.mu.RUnlock()

	analyzer, err := factory(apiKey)
	if err != nil {
		return fmt.Errorf("failed to create analyzer for tenant %s: %w", tenantID, err)
	}

	b.mu.Lock()
	b.analyzers[tenantID] = analyzer
	b.mu.Unlock()

	return nil
}

// RemoveKey はテナントのAPIキーを削除する。
func (b *BYOKManager) RemoveKey(tenantID string) {
	b.mu.Lock()
	delete(b.analyzers, tenantID)
	b.mu.Unlock()
}

// GetAnalyzer はテナントのAnalyzerを返す。未登録ならerror。
func (b *BYOKManager) GetAnalyzer(tenantID string) (Analyzer, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	a, ok := b.analyzers[tenantID]
	if !ok {
		return nil, fmt.Errorf("no API key registered for tenant %s", tenantID)
	}
	return a, nil
}

// ListTenants は登録済みテナント一覧を返す。
func (b *BYOKManager) ListTenants() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	tenants := make([]string, 0, len(b.analyzers))
	for id := range b.analyzers {
		tenants = append(tenants, id)
	}
	return tenants
}
