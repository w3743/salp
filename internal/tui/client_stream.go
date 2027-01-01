package tui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The TUI talks to a local Salp node. Drive uploads/downloads use the chunked
// streaming HTTP API so files larger than the legacy base64 JSON body limit
// work, and the transfer is not cut off by the 8s JSON client timeout.

const driveStreamRetryAttempts = 3

func (c *Client) driveStreamHTTP() *http.Client {
	return &http.Client{Transport: c.http.Transport, CheckRedirect: c.http.CheckRedirect}
}

func (c *Client) newDriveStreamRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.baseURL.String(), "/")+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	} else if c.csrf != "" {
		req.Header.Set("X-Salp-CSRF", c.csrf)
	}
	return req, nil
}

func driveStreamError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	msg := strings.TrimSpace(terminalText(string(raw)))
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.Error != "" {
		msg = parsed.Error
	}
	if msg == "" {
		msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	return errors.New(msg)
}

func (c *Client) driveStreamJSON(ctx context.Context, method, path string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := c.newDriveStreamRequest(ctx, method, path, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.driveStreamHTTP().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return driveStreamError(resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		return decodeTerminalJSON(raw, out)
	}
	return nil
}

func driveStreamWait(ctx context.Context, attempt int) error {
	t := time.NewTimer(time.Duration(attempt+1) * 250 * time.Millisecond)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) putDriveStreamChunk(ctx context.Context, uploadID string, offset int64, chunk []byte) error {
	sum := sha256.Sum256(chunk)
	hash := hex.EncodeToString(sum[:])
	path := "/api/desktop/drive/api/upload/stream/chunk?upload_id=" + url.QueryEscape(uploadID) + "&offset=" + strconv.FormatInt(offset, 10)
	var lastErr error
	for attempt := 0; attempt < driveStreamRetryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := c.newDriveStreamRequest(ctx, http.MethodPut, path, bytes.NewReader(chunk))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-Chunk-Sha256", hash)
		resp, err := c.driveStreamHTTP().Do(req)
		if err != nil {
			lastErr = err
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
			return nil
		} else {
			herr := driveStreamError(resp)
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return herr
			}
			lastErr = herr
		}
		if err := driveStreamWait(ctx, attempt); err != nil {
			return err
		}
	}
	return fmt.Errorf("upload chunk at offset %d failed after %d attempts: %w", offset, driveStreamRetryAttempts, lastErr)
}

func (c *Client) abortDriveStreamUpload(uploadID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := c.newDriveStreamRequest(ctx, http.MethodDelete, "/api/desktop/drive/api/upload/stream?upload_id="+url.QueryEscape(uploadID), nil)
	if err != nil {
		return
	}
	resp, err := c.driveStreamHTTP().Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
}

// DriveUpload streams localPath to the node in per-chunk requests. Each chunk
// carries its SHA-256, is retried on transient failures, and the whole session
// is aborted when ctx is cancelled or a chunk is definitively rejected.
func (c *Client) DriveUpload(ctx context.Context, groupID, localPath string) (DriveFile, error) {
	f, err := os.Open(localPath)
	if err != nil {
		return DriveFile{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return DriveFile{}, err
	}
	if st.IsDir() {
		return DriveFile{}, fmt.Errorf("drive upload: %q is a directory", localPath)
	}
	if st.Size() <= 0 {
		return DriveFile{}, fmt.Errorf("drive upload: %q is empty", localPath)
	}
	var initOut struct {
		OK        bool   `json:"ok"`
		UploadID  string `json:"upload_id"`
		ChunkSize int    `json:"chunk_size"`
		Error     string `json:"error"`
	}
	err = c.driveStreamJSON(ctx, http.MethodPost, "/api/desktop/drive/api/upload/stream/init", map[string]any{
		"group_id": groupID,
		"name":     filepath.Base(localPath),
		"size":     st.Size(),
		"replicas": 2,
	}, &initOut)
	if err != nil {
		return DriveFile{}, err
	}
	if !initOut.OK || initOut.UploadID == "" || initOut.ChunkSize <= 0 {
		return DriveFile{}, errors.New("drive upload: invalid init response")
	}
	uploadID := initOut.UploadID
	buf := make([]byte, initOut.ChunkSize)
	section := io.NewSectionReader(f, 0, st.Size())
	var offset int64
	for offset < st.Size() {
		if err := ctx.Err(); err != nil {
			c.abortDriveStreamUpload(uploadID)
			return DriveFile{}, err
		}
		want := int64(initOut.ChunkSize)
		if remaining := st.Size() - offset; remaining < want {
			want = remaining
		}
		if _, err := io.ReadFull(section, buf[:want]); err != nil {
			c.abortDriveStreamUpload(uploadID)
			return DriveFile{}, fmt.Errorf("drive upload: read %q at offset %d: %w", localPath, offset, err)
		}
		if err := c.putDriveStreamChunk(ctx, uploadID, offset, buf[:want]); err != nil {
			c.abortDriveStreamUpload(uploadID)
			return DriveFile{}, err
		}
		offset += want
	}
	var out struct {
		OK    bool      `json:"ok"`
		File  DriveFile `json:"file"`
		Error string    `json:"error"`
	}
	if err := c.driveStreamJSON(ctx, http.MethodPost, "/api/desktop/drive/api/upload/stream/complete", map[string]any{"upload_id": uploadID}, &out); err != nil {
		c.abortDriveStreamUpload(uploadID)
		return DriveFile{}, err
	}
	if !out.OK || out.File.FileID == "" {
		c.abortDriveStreamUpload(uploadID)
		return DriveFile{}, errors.New("drive upload: invalid complete response")
	}
	return out.File, nil
}

func (c *Client) driveStreamFileMeta(ctx context.Context, groupID, fileID string) DriveFile {
	if files, err := c.DriveFiles(ctx); err == nil {
		for _, f := range files {
			if f.FileID == fileID && (groupID == "" || f.GroupID == groupID) {
				return f
			}
		}
	}
	return DriveFile{FileID: fileID, GroupID: groupID, LocalSaved: true}
}

// DriveDownloadInGroup downloads through the streaming endpoint into a
// ".salp-part" file next to destPath. A truncated transfer is resumed with a
// Range request on the next attempt; the part file is renamed into place only
// after the body completed cleanly.
func (c *Client) DriveDownloadInGroup(ctx context.Context, groupID, fileID, destPath string) (DriveFile, error) {
	groupID = strings.TrimSpace(groupID)
	q := "/api/desktop/drive/api/download/stream?file_id=" + url.QueryEscape(fileID)
	if groupID != "" {
		q += "&group_id=" + url.QueryEscape(groupID)
	}
	if dir := filepath.Dir(destPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return DriveFile{}, err
		}
	}
	partPath := destPath + ".salp-part"
	_ = os.Remove(partPath)
	var lastErr error
	for attempt := 0; attempt < driveStreamRetryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			_ = os.Remove(partPath)
			return DriveFile{}, err
		}
		var start int64
		if st, err := os.Stat(partPath); err == nil {
			start = st.Size()
		}
		req, err := c.newDriveStreamRequest(ctx, http.MethodGet, q, nil)
		if err != nil {
			return DriveFile{}, err
		}
		if start > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
		}
		resp, err := c.driveStreamHTTP().Do(req)
		if err != nil {
			lastErr = err
			if werr := driveStreamWait(ctx, attempt); werr != nil {
				_ = os.Remove(partPath)
				return DriveFile{}, werr
			}
			continue
		}
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && start > 0 {
			resp.Body.Close()
			_ = os.Remove(partPath)
			lastErr = errors.New("resume range rejected; restarting download")
			if werr := driveStreamWait(ctx, attempt); werr != nil {
				return DriveFile{}, werr
			}
			continue
		}
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
			herr := driveStreamError(resp)
			resp.Body.Close()
			_ = os.Remove(partPath)
			if resp.StatusCode < 500 {
				return DriveFile{}, herr
			}
			lastErr = herr
			if werr := driveStreamWait(ctx, attempt); werr != nil {
				return DriveFile{}, werr
			}
			continue
		}
		if resp.StatusCode == http.StatusOK && start > 0 {
			// The server decided to send the whole file instead of honoring
			// Range; start over instead of appending a second copy.
			resp.Body.Close()
			_ = os.Remove(partPath)
			lastErr = errors.New("server ignored resume range; restarting download")
			if werr := driveStreamWait(ctx, attempt); werr != nil {
				return DriveFile{}, werr
			}
			continue
		}
		flags := os.O_CREATE | os.O_WRONLY
		if start > 0 && resp.StatusCode == http.StatusPartialContent {
			flags |= os.O_APPEND
		} else {
			flags |= os.O_TRUNC
			start = 0
		}
		pf, err := os.OpenFile(partPath, flags, 0o600)
		if err != nil {
			resp.Body.Close()
			_ = os.Remove(partPath)
			return DriveFile{}, err
		}
		n, copyErr := io.Copy(pf, resp.Body)
		closeErr := pf.Close()
		resp.Body.Close()
		if copyErr == nil && closeErr == nil && ctx.Err() == nil {
			if resp.ContentLength >= 0 && n != resp.ContentLength {
				lastErr = fmt.Errorf("drive download: short body (%d of %d bytes)", n, resp.ContentLength)
			} else {
				_ = os.Remove(destPath)
				if err := os.Rename(partPath, destPath); err != nil {
					_ = os.Remove(partPath)
					return DriveFile{}, err
				}
				return c.driveStreamFileMeta(ctx, groupID, fileID), nil
			}
		} else if copyErr != nil {
			lastErr = copyErr
		} else if closeErr != nil {
			lastErr = closeErr
		} else {
			lastErr = ctx.Err()
		}
		if ctx.Err() != nil {
			_ = os.Remove(partPath)
			return DriveFile{}, ctx.Err()
		}
		if werr := driveStreamWait(ctx, attempt); werr != nil {
			_ = os.Remove(partPath)
			return DriveFile{}, werr
		}
	}
	_ = os.Remove(partPath)
	if lastErr == nil {
		lastErr = errors.New("drive download failed")
	}
	return DriveFile{}, fmt.Errorf("drive download failed after %d attempts: %w", driveStreamRetryAttempts, lastErr)
}
