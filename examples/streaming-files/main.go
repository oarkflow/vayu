package main

import (
	"fmt"
	"log"
	"os"

	"github.com/oarkflow/vayu"
)

func main() {
	app := vayu.New(vayu.Config{StreamRequestBody: true, MaxBodyBytes: 1 << 30})
	// Streaming upload: multipart part -> disk, bounded memory
	app.Post("/upload", func(c vayu.Ctx) error {
		name, size, err := c.StreamUploadToFile("file", "/tmp/vayu-upload.bin")
		if err != nil {
			return err
		}
		return c.JSON(vayu.Map{"filename": name, "size": size})
	})
	// Streaming download: sendfile on Linux, chunked otherwise
	app.Get("/download", func(c vayu.Ctx) error {
		return c.Download("/tmp/vayu-upload.bin", "download.bin")
	})
	app.Get("/stream", func(c vayu.Ctx) error {
		f, err := os.Open("/tmp/vayu-upload.bin")
		if err != nil {
			return vayu.Err(404, "no file yet")
		}
		defer f.Close()
		return c.Stream("application/octet-stream", f)
	})
	fmt.Println("streaming-files on :3000")
	log.Fatal(app.Listen(":3000"))
}
