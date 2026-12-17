package vayu

import (
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"os"
	"path/filepath"
)

// MultipartReader streams multipart parts without buffering whole
// upload. Requires Config.StreamRequestBody for true wire streaming;
// otherwise reads from buffered body.
func (c *ctx) MultipartReader() (*multipart.Reader, error) {
	_, params, err := mime.ParseMediaType(c.Get("Content-Type"))
	if err != nil || params["boundary"] == "" {
		return nil, Err(400, "expected multipart/form-data")
	}
	return multipart.NewReader(c.BodyReader(), params["boundary"]), nil
}

// SaveStream copies r to path incrementally (bounded memory).
func SaveStream(path string, r io.Reader) (int64, error) {
	return SaveStreamLimit(path, r, 0)
}

// SaveStreamLimit atomically replaces path with bytes from r, refusing to
// store more than maxBytes when maxBytes is positive. The temporary file is
// created with owner-only permissions.
func SaveStreamLimit(path string, r io.Reader, maxBytes int64) (int64, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".vayu-upload-*")
	if err != nil {
		return 0, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	var src io.Reader = r
	if maxBytes > 0 {
		if maxBytes == int64(^uint64(0)>>1) {
			src = r
		} else {
			src = io.LimitReader(r, maxBytes+1)
		}
	}
	n, copyErr := io.CopyBuffer(f, src, make([]byte, 32*1024))
	if copyErr != nil {
		_ = f.Close()
		return n, copyErr
	}
	if maxBytes > 0 && n > maxBytes {
		_ = f.Close()
		return n, fmt.Errorf("vayu: upload exceeds maximum size of %d bytes", maxBytes)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return n, err
	}
	if err := f.Close(); err != nil {
		return n, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return n, err
	}
	return n, nil
}

// StreamUploadToFile streams first file part to disk, returns name+size.
func (c *ctx) StreamUploadToFile(field, destPath string) (string, int64, error) {
	mr, err := c.MultipartReader()
	if err != nil {
		return "", 0, err
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, err
		}
		if part.FormName() == field && part.FileName() != "" {
			n, err := SaveStreamLimit(destPath, part, c.app.cfg.MaxBodyBytes)
			return part.FileName(), n, err
		}
		_, _ = io.Copy(io.Discard, part)
	}
	return "", 0, Err(400, "file field not found")
}
