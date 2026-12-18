package vayu

import (
	"context"
	"testing"
)

func TestRuleEngineInterchangeable(t *testing.T) {
	app := New(Config{DisableStartupMessage: true})

	// Default BuiltinRuleEngine
	ok, err := app.EvalRule(nil, "{{ 10 >= 5 }}")
	if err != nil || !ok {
		t.Fatalf("expected builtin rule true, got %v (err=%v)", ok, err)
	}
	ok, err = app.EvalRule(nil, "{{ 2 >= 5 }}")
	if err != nil || ok {
		t.Fatalf("expected builtin rule false, got %v (err=%v)", ok, err)
	}

	// Swap to custom RuleEngine
	app.SetRuleEngine(RuleEngineFunc(func(_ context.Context, rule string, facts map[string]any) (bool, error) {
		amt, _ := facts["amount"].(float64)
		return rule == "vip_tier" && amt >= 100, nil
	}))
	ok, err = app.EvalRule(nil, "vip_tier", map[string]any{"amount": 150.0})
	if err != nil || !ok {
		t.Fatalf("expected swapped rule true, got %v (err=%v)", ok, err)
	}
	ok, err = app.EvalRule(nil, "vip_tier", map[string]any{"amount": 50.0})
	if err != nil || ok {
		t.Fatalf("expected swapped rule false, got %v (err=%v)", ok, err)
	}
}
