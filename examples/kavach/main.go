// Kavach end-to-end: capability + sealed field + transparency ledger.
//
// Run:  go run ./examples/kavach          (listens on 127.0.0.1:8091)
// Then: ./examples/kavach/test.sh
//
// Demo only: /mint hands out caps to anyone who can reach it. In a real
// app caps are minted after authentication (ExchangeIdentity) or by a
// trusted service, never by an open endpoint.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"log"
	"time"

	"github.com/oarkflow/vayu"
)

func main() {
	_, ledgerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	ledger, err := vayu.NewTransparencyLedger(vayu.LedgerConfig{}, vayu.WithLedgerSigner(ledgerKey))
	if err != nil {
		log.Fatal(err)
	}
	issuer, err := vayu.NewHMACCapIssuer([]byte("demo-cap-key-at-least-32-bytes-long!!"),
		vayu.IssuerSink(ledger))
	if err != nil {
		log.Fatal(err)
	}
	keyring := vayu.NewInMemoryKeyring() // dev only: loud warning, keys die with process
	sealer, err := vayu.NewSealer(keyring, vayu.WithSealEventSink(ledger))
	if err != nil {
		log.Fatal(err)
	}
	// Seal an invoice amount at rest (tenant 42, subject cust-7).
	sealed, err := sealer.SealFieldForSubject(context.Background(),
		"42", "cust-7", "invoices", "amount", []byte("50000"))
	if err != nil {
		log.Fatal(err)
	}

	app := vayu.New(vayu.Config{
		DisableStartupMessage: true,
		Caps:                  vayu.NewCapConfig(vayu.WithCapIssuer(issuer), vayu.WithCapSink(ledger)),
		Keyring:               keyring,
		Ledger:                ledger,
		Egress:                &vayu.EgressPolicy{AllowedHosts: []string{"billing.example.com:443"}},
	})

	app.Post("/mint", func(c vayu.Ctx) error {
		capv, err := issuer.Mint(vayu.CapClaims{
			Action: "invoice:pay", Resource: "invoice/991", Tenant: "42",
			MaxAmount: 50000, MaxUses: 1, ExpiresAt: time.Now().Add(time.Minute),
			Purpose: "billing", Subject: "cust-7",
		})
		if err != nil {
			return err
		}
		return c.JSON(vayu.Map{"cap": capv.Token()})
	})

	app.Route("POST", "/invoices/:id/pay").
		Use(vayu.Require(vayu.CapSpec{Action: "invoice:pay", Resource: "invoice/:id", Tenant: "42", MaxUses: 1})).
		Then(func(c vayu.Ctx) error {
			capv := c.Cap("invoice:pay")
			if !capv.Valid() {
				return vayu.Err(403, "no capability")
			}
			amount, err := sealer.OpenFieldForSubject(c.Context(),
				"42", "cust-7", "invoices", "amount", sealed)
			if err != nil {
				return err
			}
			// Attenuate offline for the downstream billing call.
			child, err := capv.Attenuate(
				vayu.CaveatMaxAmount(50000),
				vayu.CaveatExpiresIn(10*time.Second),
			)
			if err != nil {
				return err
			}
			_ = app.EmitSecurityEvent("invoice.paid", "cust-7", "42", "invoice/991",
				map[string]string{"amount": string(amount)})
			return c.JSON(vayu.Map{
				"paid": c.Params("id"), "amount": string(amount),
				"child_expires": child.Claims().ExpiresAt.Format(time.RFC3339),
			})
		})

	app.Get("/ledger/head", func(c vayu.Ctx) error {
		sth, err := ledger.TreeHead()
		if err != nil {
			return err
		}
		return c.JSON(vayu.Map{"size": sth.TreeSize, "root": sth.RootHash})
	})

	log.Println("kavach example on 127.0.0.1:8091")
	log.Fatal(app.Listen("127.0.0.1:8091"))
}
