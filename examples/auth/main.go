// Proper auth example: session + cookie, hardened mode flag.
//
// Run:  go run .          (http://localhost:3000)
// Test: ./test.sh
//
// Flow: GET /login (sets CSRF+session cookies) -> POST /login with
// _csrf -> session regenerated, user_id stored -> GET /me, /api/profile
// (default-deny: everything else requires auth) -> POST /logout.
package main

import (
	"log"
	"sync"
	"time"

	"github.com/oarkflow/vayu"
	"github.com/oarkflow/vayu/mw"
)

type user struct {
	ID       int
	Email    string
	Password string // hashed
	Name     string
}

var (
	mu    sync.Mutex
	users = map[string]*user{}
	seq   int
)

func main() {
	// ONE FLAG hardens the entire app: security headers, bot guard,
	// rate limit, signed session cookies, CSRF, default-deny auth
	// on every page + API endpoint except Skip() routes.
	app := vayu.New(vayu.Config{
		AppName:  "auth-example",
		Hardened: true,
		// >= 32 bytes, from the environment in production.
		AuthSecret: "change-me-in-production-use-env-please",
		// Local plain-HTTP example only; production uses ListenTLS.
		AllowPlainHTTP:  true,
		InsecureCookies: true, // local plain-HTTP only; Secure is forced otherwise
	})
	app.MountHealth()
	mw.SkipRoute(app, "GET", "/healthz")

	app.Get("/", mw.Skip(func(c vayu.Ctx) error {
		return c.HTML(`<h1>Vayu Auth</h1><a href="/login">Login</a> <a href="/register">Register</a>`)
	}))

	// --- Register ---
	app.Get("/register", mw.Skip(func(c vayu.Ctx) error {
		return c.HTML(`<form method="POST" action="/register">
<input type="hidden" name="_csrf" value="` + c.Locals("csrf").(string) + `">
<input name="name" placeholder="Name"><input name="email" placeholder="Email">
<input name="password" type="password" placeholder="Password">
<button>Register</button></form>`)
	}))
	app.Post("/register", mw.Skip(func(c vayu.Ctx) error {
		name, email, pw := c.FormValue("name"), c.FormValue("email"), c.FormValue("password")
		if err := (mw.PasswordPolicy{MinLength: 8, RequireDigit: true}).Validate(pw); err != nil {
			return vayu.Err(400, err.Error())
		}
		mu.Lock()
		defer mu.Unlock()
		if users[email] != nil {
			return vayu.Err(409, "email already registered")
		}
		seq++
		u := &user{ID: seq, Email: email, Name: name, Password: vayu.HashPasswordPBKDF2(pw)}
		users[email] = u
		mw.LoginUser(c, u.ID) // regenerates session ID
		c.Sess().Set("name", name)
		c.Sess().Flash("notice", "Welcome, "+name)
		return c.Redirect("/me")
	}))

	// --- Login ---
	lockout := mw.NewLockout(5, 5*time.Minute, 15*time.Minute)
	app.Get("/login", mw.Skip(func(c vayu.Ctx) error {
		return c.HTML(`<form method="POST" action="/login">
<input type="hidden" name="_csrf" value="` + c.Locals("csrf").(string) + `">
<input name="email" placeholder="Email">
<input name="password" type="password" placeholder="Password">
<label><input type="checkbox" name="remember"> Remember me</label>
<button>Login</button></form>`)
	}))
	app.Post("/login", mw.Skip(func(c vayu.Ctx) error {
		email, pw := c.FormValue("email"), c.FormValue("password")
		if err := lockout.Check(email); err != nil {
			return err
		}
		mu.Lock()
		u := users[email]
		mu.Unlock()
		if u == nil || !vayu.CheckPasswordPBKDF2(pw, u.Password) {
			lockout.Fail(email)
			return vayu.Err(401, "invalid credentials")
		}
		lockout.Success(email)
		mw.LoginUser(c, u.ID)
		c.Sess().Set("name", u.Name)
		if c.FormValue("remember") != "" {
			// encrypted remember-me cookie, 30 days
			c.SetEncryptedCookie("remember", email, "change-me-in-production-use-env",
				vayu.CookieOptions{HTTPOnly: true, SameSite: "Lax", MaxAge: 30 * 86400})
		}
		return c.Redirect("/me")
	}))

	// --- Protected (default-deny covers these automatically) ---
	app.Get("/me", func(c vayu.Ctx) error {
		return c.HTML("<h1>Hello " + mw.SanitizeHTML(c.Sess().Get("name").(string)) +
			`</h1><a href="/api/profile">API profile</a>`)
	})
	app.Get("/api/profile", func(c vayu.Ctx) error {
		return c.JSONMap(vayu.Map{
			"user_id": mw.CurrentUser(c), "name": c.Sess().Get("name"),
			"auth": c.Locals("auth_method"),
		})
	})
	app.Post("/logout", func(c vayu.Ctx) error {
		mw.LogoutUser(c)
		return c.Redirect("/")
	})

	log.Fatal(app.Listen(":3000"))
}
