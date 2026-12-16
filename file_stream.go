package vayu

import (
	"io"
	"mime"
	"mime/multipart"
	"os"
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
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return io.CopyBuffer(f, r, make([]byte, 32*1024))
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
			n, err := SaveStream(destPath, part)
			return part.FileName(), n, err
		}
		_, _ = io.Copy(io.Discard, part)
	}
	return "", 0, Err(400, "file field not found")
}
