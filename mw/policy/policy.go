// Package policy is a fail-closed authorization middleware: a missing
// evaluator, missing app, empty rule, evaluator error or panic all deny.
package policy

import "github.com/oarkflow/vayu"

// New evaluates eval(c) and aborts with 403 Forbidden if denied.
// A nil evaluator denies every request (never silently allows).
func New(eval func(c vayu.Ctx) (allow bool, reason string)) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if eval == nil {
				return vayu.Err(403, "forbidden by policy")
			}
			allow, reason := evalSafe(eval, c)
			if !allow {
				if reason == "" {
					reason = "forbidden by policy"
				}
				return vayu.Err(403, reason)
			}
			return next(c)
		}
	}
}

func evalSafe(eval func(c vayu.Ctx) (bool, string), c vayu.Ctx) (allow bool, reason string) {
	defer func() {
		if recover() != nil {
			allow, reason = false, "forbidden by policy"
		}
	}()
	return eval(c)
}

// Rule evaluates a named/expression rule via the app's RuleEngine and
// aborts with 403 if false, if there is no app, if the rule is empty,
// or if evaluation errors.
func Rule(rule string, message ...string) vayu.Middleware {
	msg := "forbidden by policy"
	if len(message) > 0 && message[0] != "" {
		msg = message[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if rule == "" || c.App() == nil {
				return vayu.Err(403, msg)
			}
			ok, err := evalRuleSafe(c, rule)
			if err != nil || !ok {
				return vayu.Err(403, msg)
			}
			return next(c)
		}
	}
}

func evalRuleSafe(c vayu.Ctx, rule string) (ok bool, err error) {
	defer func() {
		if recover() != nil {
			ok, err = false, vayu.Err(403, "forbidden by policy")
		}
	}()
	return c.App().EvalRule(c, rule)
}
