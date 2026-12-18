package vayu

import (
	"context"
	"strings"
)

// RuleEngine is the interchangeable rule/policy evaluation interface for Vayu.
// By default, App uses BuiltinRuleEngine (Vayu's expression evaluator).
// External engines such as github.com/oarkflow/rules can be plugged in via
// Config.RuleEngine or app.SetRuleEngine(...).
type RuleEngine interface {
	Evaluate(ctx context.Context, rule string, facts map[string]any) (bool, error)
}

// RuleEngineFunc adapts a function to the RuleEngine interface.
type RuleEngineFunc func(ctx context.Context, rule string, facts map[string]any) (bool, error)

// Evaluate implements RuleEngine.
func (fn RuleEngineFunc) Evaluate(ctx context.Context, rule string, facts map[string]any) (bool, error) {
	return fn(ctx, rule, facts)
}

// BuiltinRuleEngine evaluates Vayu expression rules (e.g. "{{ $json.amount >= 100 }}").
type BuiltinRuleEngine struct{}

// Evaluate implements RuleEngine using Vayu's built-in expression compiler.
func (BuiltinRuleEngine) Evaluate(_ context.Context, rule string, facts map[string]any) (bool, error) {
	c := &ctx{
		vars: make(map[string]any, len(facts)),
	}
	for k, v := range facts {
		c.vars[k] = v
	}
	if j, ok := facts["json"]; ok {
		c.jsonData = j
		c.jsonOK = true
	} else if len(facts) > 0 {
		c.jsonData = facts
		c.jsonOK = true
	}
	return EvalCondition(c, rule)
}

type ruleEngineHolder struct {
	engine RuleEngine
}

// SetRuleEngine configures the server's interchangeable rule/policy engine.
func (a *App) SetRuleEngine(re RuleEngine) *App {
	if a == nil {
		return nil
	}
	a.ruleEngine.Store(&ruleEngineHolder{engine: re})
	return a
}

// RuleEngine returns the configured RuleEngine, defaulting to BuiltinRuleEngine.
func (a *App) RuleEngine() RuleEngine {
	if a != nil {
		if h := a.ruleEngine.Load(); h != nil && h.engine != nil {
			return h.engine
		}
	}
	return BuiltinRuleEngine{}
}

// EvalRule evaluates rule using the configured RuleEngine (or BuiltinRuleEngine
// by default) with facts derived from c and any extra fact maps.
func (a *App) EvalRule(c Ctx, rule string, facts ...map[string]any) (bool, error) {
	re := a.RuleEngine()
	if _, isBuiltin := re.(BuiltinRuleEngine); isBuiltin {
		if cc, ok := c.(*ctx); ok && len(facts) == 0 {
			return EvalCondition(cc, rule)
		}
	}
	merged := BuildRuleFacts(c, facts...)
	bg := context.Background()
	if c != nil && c.Context() != nil {
		bg = c.Context()
	}
	return re.Evaluate(bg, rule, merged)
}

// BuildRuleFacts builds a flat facts map from a request Ctx and optional extra maps.
func BuildRuleFacts(c Ctx, extra ...map[string]any) map[string]any {
	facts := map[string]any{}
	if c != nil {
		facts["method"] = c.Method()
		facts["path"] = c.Path()
		facts["ip"] = c.IP()
		if p := c.Principal(); p.ID != "" {
			facts["subject"] = p.ID
		}
		if t, _ := c.Locals("tenant").(string); t != "" {
			facts["tenant"] = t
		}
		if r, _ := c.Locals("role").(string); r != "" {
			facts["role"] = r
		}
		if jd := c.JSONData(); jd != nil {
			facts["json"] = jd
			if m, ok := jd.(map[string]any); ok {
				for k, v := range m {
					if _, exists := facts[k]; !exists {
						facts[k] = v
					}
				}
			}
		}
		if cc, ok := c.(*ctx); ok {
			for k, v := range cc.vars {
				if !strings.HasPrefix(k, "_") {
					facts[k] = v
				}
			}
		}
	}
	for _, m := range extra {
		for k, v := range m {
			facts[k] = v
		}
	}
	return facts
}
