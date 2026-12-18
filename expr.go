package vayu

import (
	"fmt"
	"strconv"
	"strings"
)

// Condition expressions: a small, safe language compiled at deploy time.
//   {{ $json.total > 0 && $auth.plan == "pro" }}
//   {{ len($json.items) >= 1 || $vars.isAdmin }}
// Data: $json, $vars, $headers, $params, $query, $method, $protocol,
// $node["Name"] (previous node output). Operators: == != >= <= > <
// && || ! + - * / %, `in`, contains(), startsWith().

type exprNode interface{ eval(c *ctx) (any, error) }

type litNode struct{ v any }

func (n litNode) eval(c *ctx) (any, error) { return n.v, nil }

type pathNode struct{ parts []string }

func (n pathNode) eval(c *ctx) (any, error) {
	if len(n.parts) == 0 {
		return nil, nil
	}
	if c.stateMu != nil {
		c.stateMu.Lock()
		defer c.stateMu.Unlock()
	}
	var cur any
	switch n.parts[0] {
	case "$json":
		cur = c.JSONData()
	case "$vars":
		cur = c.vars
	case "$headers":
		m := map[string]any{}
		for k, vs := range c.headers {
			if len(vs) > 0 {
				m[k] = vs[0]
			}
		}
		cur = m
	case "$params":
		cur = c.AllParams()
	case "$query":
		c.parseQuery()
		m := map[string]any{}
		for k := range c.query {
			m[k] = c.query.Get(k)
		}
		cur = m
	case "$method":
		return c.method, nil
	case "$protocol":
		return c.protocol, nil
	case "$node":
		cur = c.outputs
	case "$auth":
		cur = c.locals["auth"]
	case "$item":
		cur = c.locals["item"]
	case "$index":
		cur = c.locals["index"]
	default:
		v, ok := c.contextRoot(n.parts[0])
		if !ok {
			return nil, fmt.Errorf("vayu expr: unknown root %q", n.parts[0])
		}
		cur = v
	}
	for _, p := range n.parts[1:] {
		cur = dig(cur, p)
		if cur == nil {
			return nil, nil
		}
	}
	return cur, nil
}

func dig(cur any, key string) any {
	switch v := cur.(type) {
	case map[string]any:
		return v[key]
	case map[string]string:
		if s, ok := v[key]; ok {
			return s
		}
	case []any:
		if i, err := strconv.Atoi(key); err == nil && i >= 0 && i < len(v) {
			return v[i]
		}
	}
	return nil
}

type unaryNode struct {
	op string
	x  exprNode
}

func (n unaryNode) eval(c *ctx) (any, error) {
	v, err := n.x.eval(c)
	if err != nil {
		return nil, err
	}
	switch n.op {
	case "!":
		return !truthy(v), nil
	case "-":
		f, _ := toFloat(v)
		return -f, nil
	case "len":
		switch t := v.(type) {
		case string:
			return float64(len(t)), nil
		case []any:
			return float64(len(t)), nil
		case map[string]any:
			return float64(len(t)), nil
		case nil:
			return float64(0), nil
		}
		return float64(0), nil
	}
	return nil, fmt.Errorf("vayu expr: bad unary %q", n.op)
}

type binaryNode struct {
	op   string
	l, r exprNode
}

func (n binaryNode) eval(c *ctx) (any, error) {
	if n.op == "&&" {
		l, err := n.l.eval(c)
		if err != nil || !truthy(l) {
			return false, err
		}
		r, err := n.r.eval(c)
		return truthy(r), err
	}
	if n.op == "||" {
		l, err := n.l.eval(c)
		if err == nil && truthy(l) {
			return true, nil
		}
		r, err := n.r.eval(c)
		return truthy(r), err
	}
	l, err := n.l.eval(c)
	if err != nil {
		return nil, err
	}
	r, err := n.r.eval(c)
	if err != nil {
		return nil, err
	}
	switch n.op {
	case "==":
		return valuesEqual(l, r), nil
	case "!=":
		return !valuesEqual(l, r), nil
	case ">", "<", ">=", "<=":
		lf, lok := toFloat(l)
		rf, rok := toFloat(r)
		if lok && rok {
			switch n.op {
			case ">":
				return lf > rf, nil
			case "<":
				return lf < rf, nil
			case ">=":
				return lf >= rf, nil
			case "<=":
				return lf <= rf, nil
			}
		}
		ls, rs := fmt.Sprint(l), fmt.Sprint(r)
		switch n.op {
		case ">":
			return ls > rs, nil
		case "<":
			return ls < rs, nil
		case ">=":
			return ls >= rs, nil
		case "<=":
			return ls <= rs, nil
		}
	case "+", "-", "*", "/", "%":
		lf, _ := toFloat(l)
		rf, _ := toFloat(r)
		switch n.op {
		case "+":
			if ls, ok := l.(string); ok {
				return ls + fmt.Sprint(r), nil
			}
			return lf + rf, nil
		case "-":
			return lf - rf, nil
		case "*":
			return lf * rf, nil
		case "/":
			if rf == 0 {
				return nil, fmt.Errorf("vayu expr: division by zero")
			}
			return lf / rf, nil
		case "%":
			if int64(rf) == 0 {
				return nil, fmt.Errorf("vayu expr: modulo by zero")
			}
			return float64(int64(lf) % int64(rf)), nil
		}
	case "in":
		if arr, ok := r.([]any); ok {
			for _, e := range arr {
				if valuesEqual(l, e) {
					return true, nil
				}
			}
		}
		return false, nil
	case "contains":
		return strings.Contains(fmt.Sprint(l), fmt.Sprint(r)), nil
	case "startsWith":
		return strings.HasPrefix(fmt.Sprint(l), fmt.Sprint(r)), nil
	case "endsWith":
		return strings.HasSuffix(fmt.Sprint(l), fmt.Sprint(r)), nil
	}
	return nil, fmt.Errorf("vayu expr: bad operator %q", n.op)
}

func truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case float64:
		return t != 0
	case int:
		return t != 0
	}
	return true
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case string:
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	case bool:
		if t {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func valuesEqual(l, r any) bool {
	if lf, ok := toFloat(l); ok {
		if rf, ok := toFloat(r); ok {
			// avoid "1" == 1 surprises only when both numeric-looking;
			// string vs string stays string compare below.
			_, lIsStr := l.(string)
			_, rIsStr := r.(string)
			if !(lIsStr && rIsStr) {
				return lf == rf
			}
		}
	}
	return fmt.Sprint(l) == fmt.Sprint(r)
}

// ---- lexer / parser ----

type token struct{ kind, val string }

func lexExpr(s string) ([]token, error) {
	var toks []token
	i := 0
	for i < len(s) {
		ch := s[i]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n':
			i++
		case ch == '"' || ch == '\'':
			j := i + 1
			var b strings.Builder
			for j < len(s) && s[j] != ch {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				b.WriteByte(s[j])
				j++
			}
			if j >= len(s) {
				return nil, fmt.Errorf("vayu expr: unterminated string")
			}
			toks = append(toks, token{"str", b.String()})
			i = j + 1
		case ch >= '0' && ch <= '9':
			j := i
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == '.') {
				j++
			}
			toks = append(toks, token{"num", s[i:j]})
			i = j
		case ch == '$' || ch == '_' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z':
			j := i
			for j < len(s) {
				c := s[j]
				if c == '.' {
					// part of path only if followed by ident start
					if j+1 < len(s) && (s[j+1] == '_' || s[j+1] >= 'a' && s[j+1] <= 'z' || s[j+1] >= 'A' && s[j+1] <= 'Z') {
						j++
						continue
					}
					break
				}
				if c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
					j++
					continue
				}
				// hyphen inside a path segment, e.g. $headers.x-plan
				if c == '-' && s[i] == '$' && j+1 < len(s) && (s[j+1] >= 'a' && s[j+1] <= 'z' || s[j+1] >= 'A' && s[j+1] <= 'Z') {
					j++
					continue
				}
				break
			}
			word := s[i:j]
			// $node["Name"] support
			if j < len(s) && s[j] == '[' {
				k := strings.Index(s[j:], "]")
				if k < 0 {
					return nil, fmt.Errorf("vayu expr: unterminated [")
				}
				inner := strings.Trim(s[j+1:j+k], `"' `)
				word = word + "." + inner
				j = j + k + 1
				// continue .path after ]
				for j < len(s) && s[j] == '.' {
					k2 := j + 1
					for k2 < len(s) && (s[k2] == '_' || s[k2] >= 'a' && s[k2] <= 'z' || s[k2] >= 'A' && s[k2] <= 'Z' || s[k2] >= '0' && s[k2] <= '9') {
						k2++
					}
					word += s[j:k2]
					j = k2
				}
			}
			toks = append(toks, token{"ident", word})
			i = j
		default:
			two := ""
			if i+1 < len(s) {
				two = s[i : i+2]
			}
			switch two {
			case "&&", "||", "==", "!=", ">=", "<=":
				toks = append(toks, token{"op", two})
				i += 2
			default:
				if strings.ContainsRune("><!+-*/%(),", rune(ch)) {
					toks = append(toks, token{"op", string(ch)})
					i++
				} else {
					return nil, fmt.Errorf("vayu expr: unexpected character %q", ch)
				}
			}
		}
	}
	toks = append(toks, token{"eof", ""})
	return toks, nil
}

type exprParser struct {
	toks []token
	pos  int
}

func (p *exprParser) peek() token { return p.toks[p.pos] }
func (p *exprParser) next() token { t := p.toks[p.pos]; p.pos++; return t }
func (p *exprParser) accept(op string) bool {
	if p.peek().kind == "op" && p.peek().val == op {
		p.pos++
		return true
	}
	return false
}

func (p *exprParser) parseOr() (exprNode, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.accept("||") {
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l = binaryNode{"||", l, r}
	}
	return l, nil
}

func (p *exprParser) parseAnd() (exprNode, error) {
	l, err := p.parseCmp()
	if err != nil {
		return nil, err
	}
	for p.accept("&&") {
		r, err := p.parseCmp()
		if err != nil {
			return nil, err
		}
		l = binaryNode{"&&", l, r}
	}
	return l, nil
}

func (p *exprParser) parseCmp() (exprNode, error) {
	l, err := p.parseAdd()
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		if t.kind == "op" && (t.val == "==" || t.val == "!=" || t.val == ">" ||
			t.val == "<" || t.val == ">=" || t.val == "<=") {
			p.next()
			r, err := p.parseAdd()
			if err != nil {
				return nil, err
			}
			l = binaryNode{t.val, l, r}
			continue
		}
		if t.kind == "ident" && (t.val == "in" || t.val == "contains" ||
			t.val == "startsWith" || t.val == "endsWith") {
			p.next()
			r, err := p.parseAdd()
			if err != nil {
				return nil, err
			}
			l = binaryNode{t.val, l, r}
			continue
		}
		return l, nil
	}
}

func (p *exprParser) parseAdd() (exprNode, error) {
	l, err := p.parseMul()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == "op" && (p.peek().val == "+" || p.peek().val == "-") {
		op := p.next().val
		r, err := p.parseMul()
		if err != nil {
			return nil, err
		}
		l = binaryNode{op, l, r}
	}
	return l, nil
}

func (p *exprParser) parseMul() (exprNode, error) {
	l, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == "op" && (p.peek().val == "*" || p.peek().val == "/" || p.peek().val == "%") {
		op := p.next().val
		r, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		l = binaryNode{op, l, r}
	}
	return l, nil
}

func (p *exprParser) parseUnary() (exprNode, error) {
	if p.accept("!") {
		x, err := p.parseUnary()
		return unaryNode{"!", x}, err
	}
	if p.accept("-") {
		x, err := p.parseUnary()
		return unaryNode{"-", x}, err
	}
	return p.parsePrimary()
}

func (p *exprParser) parsePrimary() (exprNode, error) {
	t := p.next()
	switch t.kind {
	case "num":
		f, _ := strconv.ParseFloat(t.val, 64)
		return litNode{f}, nil
	case "str":
		return litNode{t.val}, nil
	case "op":
		if t.val == "(" {
			n, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			if !p.accept(")") {
				return nil, fmt.Errorf("vayu expr: missing )")
			}
			return n, nil
		}
	case "ident":
		switch t.val {
		case "true":
			return litNode{true}, nil
		case "false":
			return litNode{false}, nil
		case "null":
			return litNode{nil}, nil
		case "len":
			if p.accept("(") {
				x, err := p.parseOr()
				if err != nil {
					return nil, err
				}
				if !p.accept(")") {
					return nil, fmt.Errorf("vayu expr: missing ) after len(")
				}
				return unaryNode{"len", x}, nil
			}
		}
		if strings.HasPrefix(t.val, "$") {
			return pathNode{strings.Split(t.val, ".")}, nil
		}
		return nil, fmt.Errorf("vayu expr: unknown identifier %q", t.val)
	}
	return nil, fmt.Errorf("vayu expr: unexpected token %q", t.val)
}

// CompileCondition compiles a condition expression (with or without
// {{ }} wrappers) into an evaluator.
func CompileCondition(expr string) (func(c *ctx) (bool, error), error) {
	s := strings.TrimSpace(expr)
	s = strings.TrimPrefix(s, "{{")
	s = strings.TrimSuffix(s, "}}")
	s = strings.TrimSpace(s)
	toks, err := lexExpr(s)
	if err != nil {
		return nil, err
	}
	p := &exprParser{toks: toks}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != "eof" {
		return nil, fmt.Errorf("vayu expr: trailing tokens in %q", expr)
	}
	return func(c *ctx) (bool, error) {
		v, err := n.eval(c)
		return truthy(v), err
	}, nil
}

// EvalCondition compiles and evaluates a condition in one call.
func EvalCondition(c *ctx, expr string) (bool, error) {
	fn, err := CompileCondition(expr)
	if err != nil {
		return false, err
	}
	return fn(c)
}

// EvalTemplate evaluates a single "{{ expr }}" (or bare expression)
// and returns its value.
func EvalTemplate(c *ctx, s string) (any, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{{")
	s = strings.TrimSuffix(s, "}}")
	toks, err := lexExpr(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	p := &exprParser{toks: toks}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	return node.eval(c)
}

// RenderTemplateString replaces {{ expr }} occurrences with values.
func RenderTemplateString(c *ctx, s string) (string, error) {
	var out strings.Builder
	for {
		start := strings.Index(s, "{{")
		if start < 0 {
			out.WriteString(s)
			break
		}
		out.WriteString(s[:start])
		end := strings.Index(s[start:], "}}")
		if end < 0 {
			return "", fmt.Errorf("vayu: unclosed template expression")
		}
		expr := s[start : start+end+2]
		val, err := EvalTemplate(c, expr)
		if err != nil {
			return "", err
		}
		out.WriteString(fmt.Sprint(val))
		s = s[start+end+2:]
	}
	return out.String(), nil
}
