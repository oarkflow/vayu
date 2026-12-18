package vayu

import (
	"reflect"
	"sync"

	"github.com/oarkflow/vayu/json"
)

// Validatable can be implemented by typed request structs for automatic 422 validation.
type Validatable interface {
	Validate() error
}

var typedRespPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 512)
		return &b
	},
}

// Handle registers a compile-time typed route handler using vayu/json's zero-boxing
// UnmarshalTyped[Req] and MarshalAppendTyped[Res].
func Handle[Req, Res any](a *App, method, path string, fn func(Ctx, Req) (Res, error)) *Route {
	reqType := reflect.TypeFor[Req]()
	isEmptyReq := reqType.Kind() == reflect.Struct && reqType.NumField() == 0
	resType := reflect.TypeFor[Res]()
	isEmptyRes := resType.Kind() == reflect.Struct && resType.NumField() == 0

	return a.Route(method, path).Then(func(c Ctx) error {
		var req Req
		if !isEmptyReq {
			body := c.Body()
			if len(body) > 0 {
				if err := json.UnmarshalTyped(body, &req); err != nil {
					return NewError("bad_request", "invalid JSON payload").WithCause(err)
				}
			}
			if v, ok := any(&req).(Validatable); ok {
				if err := v.Validate(); err != nil {
					return NewError("validation", err.Error()).WithCause(err)
				}
			} else if v, ok := any(req).(Validatable); ok {
				if err := v.Validate(); err != nil {
					return NewError("validation", err.Error()).WithCause(err)
				}
			}
		}
		res, err := fn(c, req)
		if err != nil {
			return err
		}
		if isEmptyRes {
			return c.NoContent()
		}
		bp := typedRespPool.Get().(*[]byte)
		buf, err := json.MarshalAppendTyped((*bp)[:0], res)
		if err != nil {
			if cap(buf) <= 64<<10 {
				*bp = buf
				typedRespPool.Put(bp)
			}
			return err
		}
		c.SetContentType("application/json")
		sendErr := c.SendBytes(buf)
		if cap(buf) <= 64<<10 {
			*bp = buf
			typedRespPool.Put(bp)
		}
		return sendErr
	})
}

func HandleGet[Req, Res any](a *App, path string, fn func(Ctx, Req) (Res, error)) *Route {
	return Handle[Req, Res](a, "GET", path, fn)
}
func HandlePost[Req, Res any](a *App, path string, fn func(Ctx, Req) (Res, error)) *Route {
	return Handle[Req, Res](a, "POST", path, fn)
}
func HandlePut[Req, Res any](a *App, path string, fn func(Ctx, Req) (Res, error)) *Route {
	return Handle[Req, Res](a, "PUT", path, fn)
}
func HandlePatch[Req, Res any](a *App, path string, fn func(Ctx, Req) (Res, error)) *Route {
	return Handle[Req, Res](a, "PATCH", path, fn)
}
func HandleDelete[Req, Res any](a *App, path string, fn func(Ctx, Req) (Res, error)) *Route {
	return Handle[Req, Res](a, "DELETE", path, fn)
}
