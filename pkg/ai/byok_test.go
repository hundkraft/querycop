package ai

import (
	"sort"
	"testing"
)

func TestBYOKManagerRegisterAndGet(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)
	mgr.SetFactory(func(apiKey string) (Analyzer, error) {
		return &MockAnalyzer{}, nil
	})

	if err := mgr.RegisterKey("tenant-a", "sk-test-a"); err != nil {
		t.Fatalf("RegisterKey failed: %v", err)
	}

	a, err := mgr.GetAnalyzer("tenant-a")
	if err != nil {
		t.Fatalf("GetAnalyzer failed: %v", err)
	}
	if a == nil {
		t.Fatal("GetAnalyzer returned nil")
	}
}

func TestBYOKManagerGetUnregistered(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)

	_, err := mgr.GetAnalyzer("unknown-tenant")
	if err == nil {
		t.Fatal("expected error for unregistered tenant, got nil")
	}
}

func TestBYOKManagerRemoveKey(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)
	mgr.SetFactory(func(apiKey string) (Analyzer, error) {
		return &MockAnalyzer{}, nil
	})

	_ = mgr.RegisterKey("tenant-a", "sk-a")
	mgr.RemoveKey("tenant-a")

	_, err := mgr.GetAnalyzer("tenant-a")
	if err == nil {
		t.Fatal("expected error after RemoveKey, got nil")
	}
}

func TestBYOKManagerRemoveNonExistent(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)
	// パニックしないことを確認
	mgr.RemoveKey("nonexistent")
}

func TestBYOKManagerListTenants(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)
	mgr.SetFactory(func(apiKey string) (Analyzer, error) {
		return &MockAnalyzer{}, nil
	})

	_ = mgr.RegisterKey("tenant-a", "sk-a")
	_ = mgr.RegisterKey("tenant-b", "sk-b")
	_ = mgr.RegisterKey("tenant-c", "sk-c")

	tenants := mgr.ListTenants()
	if len(tenants) != 3 {
		t.Fatalf("expected 3 tenants, got %d", len(tenants))
	}

	sort.Strings(tenants)
	expected := []string{"tenant-a", "tenant-b", "tenant-c"}
	for i, want := range expected {
		if tenants[i] != want {
			t.Errorf("tenants[%d] = %q, want %q", i, tenants[i], want)
		}
	}
}

func TestBYOKManagerListTenantsEmpty(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)
	tenants := mgr.ListTenants()
	if len(tenants) != 0 {
		t.Errorf("expected 0 tenants, got %d", len(tenants))
	}
}

func TestBYOKManagerRegisterOverwrite(t *testing.T) {
	mgr := NewBYOKManager(ProviderOpenAI)
	callCount := 0
	mgr.SetFactory(func(apiKey string) (Analyzer, error) {
		callCount++
		return &MockAnalyzer{}, nil
	})

	_ = mgr.RegisterKey("tenant-a", "sk-old")
	_ = mgr.RegisterKey("tenant-a", "sk-new")

	if callCount != 2 {
		t.Errorf("factory called %d times, want 2", callCount)
	}

	tenants := mgr.ListTenants()
	if len(tenants) != 1 {
		t.Errorf("expected 1 tenant after overwrite, got %d", len(tenants))
	}
}
