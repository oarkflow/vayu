package policy

import "github.com/oarkflow/vayu"

// New evaluates eval(c) and aborts with 403 Forbidden if denied.
func New(eval func(c vayu.Ctx) (allow bool, reason string)) vayu.Middleware {
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if eval != nil {
				if allow, reason := eval(c); !allow {
					if reason == "" {
						reason = "forbidden by policy"
					}
					return vayu.Err(403, reason)
				}
			}
			return next(c)
		}
	}
}

// Rule evaluates a named/expression rule via the server's interchangeable
// app.RuleEngine() (default BuiltinRuleEngine) and aborts with 403 if false.
func Rule(rule string, message ...string) vayu.Middleware {
	msg := "forbidden by policy"
	if len(message) > 0 && message[0] != "" {
		msg = message[0]
	}
	return func(next vayu.Handler) vayu.Handler {
		return func(c vayu.Ctx) error {
			if c.App() != nil {
				ok, err := c.App().EvalRule(c, rule)
				if err != nil {
					return err
				}
				if !ok {
					return vayu.Err(403, msg)
				}
			}
			return next(c)
		}
	}
}
