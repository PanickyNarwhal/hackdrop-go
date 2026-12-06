package airdrop

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func buildRawBplist(objects [][]byte, topObject int) []byte {
	var buf bytes.Buffer
	buf.WriteString("bplist00")
	offsets := make([]int, len(objects))
	for i, obj := range objects {
		offsets[i] = buf.Len()
		buf.Write(obj)
	}
	tableStart := buf.Len()
	for _, off := range offsets {
		_ = binary.Write(&buf, binary.BigEndian, uint16(off))
	}
	var trailer [32]byte
	trailer[6] = 2
	trailer[7] = 1
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objects)))
	binary.BigEndian.PutUint64(trailer[16:24], uint64(topObject))
	binary.BigEndian.PutUint64(trailer[24:32], uint64(tableStart))
	buf.Write(trailer[:])
	return buf.Bytes()
}

func TestDecodeBinaryPlistRejectsExponentialExpansion(t *testing.T) {
	const depth = 24
	objects := make([][]byte, 0, depth+1)
	for i := 0; i < depth; i++ {
		next := byte(i + 1)
		objects = append(objects, []byte{0xA4, next, next, next, next})
	}
	objects = append(objects, []byte{0x10, 0x01})

	done := make(chan error, 1)
	go func() {
		_, err := DecodeBinaryPlist(buildRawBplist(objects, 0))
		done <- err
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("DecodeBinaryPlist did not bail out on an exponentially expanding payload")
	}
}

func TestDecodeBinaryPlistRejectsHugeLength(t *testing.T) {
	obj := []byte{0x5F, 0x13, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	raw := buildRawBplist([][]byte{obj}, 0)
	if _, err := DecodeBinaryPlist(raw); err == nil {
		t.Fatal("expected an error for an oversized length integer")
	}
}

func buildRawCPIO(t *testing.T, entries []struct {
	name    string
	size    int64
	content []byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	for i, e := range entries {
		if err := writeODCHeader(gz, i+1, e.name, 0644, time.Now(), e.size); err != nil {
			t.Fatal(err)
		}
		if _, err := gz.Write(e.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeODCTrailer(gz); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractRejectsTruncatedEntry(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if err := writeODCHeader(gz, 1, "./short.txt", 0644, time.Now(), 100); err != nil {
		t.Fatal(err)
	}
	_, _ = gz.Write([]byte("only ten b"))
	_ = gz.Close()

	outDir := t.TempDir()
	if _, err := ExtractGzipCPIOArchive(&buf, outDir, nil); err == nil {
		t.Fatal("expected an error for a truncated CPIO entry")
	}
	if _, err := os.Stat(filepath.Join(outDir, "short.txt")); !os.IsNotExist(err) {
		t.Fatal("partial file should have been removed")
	}
}

func TestExtractPathHandling(t *testing.T) {
	archive := buildRawCPIO(t, []struct {
		name    string
		size    int64
		content []byte
	}{
		{"./..notes.txt", 2, []byte("ok")},
		{"../escape.txt", 3, []byte("bad")},
		{"/etc/abs.txt", 3, []byte("bad")},
	})

	parent := t.TempDir()
	outDir := filepath.Join(parent, "out")
	extracted, err := ExtractGzipCPIOArchive(bytes.NewReader(archive), outDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(extracted) != 1 {
		t.Fatalf("expected 1 extracted file, got %v", extracted)
	}
	if _, err := os.Stat(filepath.Join(outDir, "..notes.txt")); err != nil {
		t.Fatalf("expected ..notes.txt to be extracted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(parent, "escape.txt")); !os.IsNotExist(err) {
		t.Fatal("traversal entry escaped the destination directory")
	}
}

func TestPendingPromptLifecycle(t *testing.T) {
	srv, err := NewServer("aabbccddeeff", "Receiver", "MacBookPro18,1", t.TempDir(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: srv.tlsConfig}}
	body := buildAskRequestBinaryPlist("Sender", "iPhone", "112233", []FileEntry{{FileName: "a.png", FileBomPath: "./a.png"}})

	status := make(chan int, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://127.0.0.1:"+strconv.Itoa(srv.Port())+"/Ask", bytes.NewReader(body))
		resp, err := client.Do(req)
		if err != nil {
			status <- -1
			return
		}
		resp.Body.Close()
		status <- resp.StatusCode
	}()

	var prompts []TransferPrompt
	for i := 0; i < 100; i++ {
		prompts = srv.PendingPrompts()
		if len(prompts) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(prompts) != 1 || prompts[0].SenderComputerName != "Sender" {
		t.Fatalf("expected one pending prompt from Sender, got %+v", prompts)
	}

	if !srv.RespondToAsk(prompts[0].TransferID, true) {
		t.Fatal("RespondToAsk returned false")
	}
	if code := <-status; code != http.StatusOK {
		t.Fatalf("expected /Ask to return 200 after accept, got %d", code)
	}
	if left := srv.PendingPrompts(); len(left) != 0 {
		t.Fatalf("expected no pending prompts after responding, got %+v", left)
	}
	if srv.RespondToAsk(prompts[0].TransferID, true) {
		t.Fatal("responding twice should not succeed")
	}
}
