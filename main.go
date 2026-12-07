package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"hackdrop-go/pkg/daemon"
)

//go:embed frontend/dist/*
var embeddedAssets embed.FS

func main() {
	headless := flag.Bool("cli", false, "Run in headless CLI mode without opening the desktop GUI window")
	uiPort := flag.Int("ui-port", 0, "Local port for the desktop UI bridge (0 = auto)")
	flag.Parse()

	coord, err := daemon.NewCoordinator()
	if err != nil {
		log.Fatalf("Failed to initialize HackDrop coordinator: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	app := NewApp(coord)
	app.startup(ctx)
	defer app.shutdown(ctx)

	state := app.GetState()
	fmt.Printf("============================================================\n")
	fmt.Printf("  HackDrop (FOSS AWDL / NAN / IPv6 AirDrop Bridge)\n")
	fmt.Printf("  Node Name : %s (%s)\n", state.ComputerName, state.DeviceID)
	fmt.Printf("  Local IP  : %s:%d (IPv6 %s)\n", state.LocalIPv4, state.HTTPSPort, state.LocalIPv6)
	fmt.Printf("  Downloads : %s\n", state.DownloadDir)
	fmt.Printf("  BLE Frame : %s\n", state.BLEFrameHex)
	fmt.Printf("  Version   : 0.3.1-alpha\n")
	fmt.Printf("============================================================\n")

	if !*headless {
		url, err := startDesktopUIServer(ctx, app, *uiPort)
		if err != nil {
			log.Fatalf("Failed to start UI server: %v", err)
		}
		fmt.Printf("  Desktop UI: %s\n", url)
		launchNativeAppWindow(url)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	fmt.Println("\nShutting down HackDrop cleanly...")
}

func startDesktopUIServer(ctx context.Context, app *App, preferredPort int) (string, error) {
	distFS, err := fs.Sub(embeddedAssets, "frontend/dist")
	if err != nil {
		return "", err
	}

	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(distFS)))

	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, app.GetState())
	})

	mux.HandleFunc("/api/wakeup", func(w http.ResponseWriter, r *http.Request) {
		hexStr := app.TriggerWakeup()
		writeJSON(w, map[string]string{"status": "ok", "bleFrameHex": hexStr})
	})

	mux.HandleFunc("/api/scan-subnet", func(w http.ResponseWriter, r *http.Request) {
		found := app.ScanSubnet()
		writeJSON(w, map[string]any{"status": "ok", "found": found})
	})

	mux.HandleFunc("/api/peer/add", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			DisplayName string `json:"displayName"`
			ModelName   string `json:"modelName"`
			IPAddr      string `json:"ipAddr"`
			Port        int    `json:"port"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		peer := app.AddPeer(req.DisplayName, req.ModelName, req.IPAddr, req.Port)
		writeJSON(w, peer)
	})

	mux.HandleFunc("/api/send", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			PeerID    string   `json:"peerId"`
			FilePaths []string `json:"filePaths"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := app.SendFiles(req.PeerID, req.FilePaths); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]string{"status": "sent"})
	})

	mux.HandleFunc("/api/upload-temp", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(64 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer func() { _ = r.MultipartForm.RemoveAll() }()

		peerID := r.FormValue("peerId")
		files := r.MultipartForm.File["files"]
		if len(files) == 0 {
			http.Error(w, "no files uploaded", http.StatusBadRequest)
			return
		}

		// each send gets its own temp folder, deleted when the request finishes
		tmpDir, err := os.MkdirTemp("", "hackdrop-staging-")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer os.RemoveAll(tmpDir)

		var stagedPaths []string
		for _, fh := range files {
			dstPath, err := stageUploadedFile(fh, tmpDir)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			stagedPaths = append(stagedPaths, dstPath)
		}

		if err := app.SendFiles(peerID, stagedPaths); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]any{"status": "sent", "files": len(stagedPaths)})
	})

	mux.HandleFunc("/api/prompt", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			TransferID string `json:"transferId"`
			Accept     bool   `json:"accept"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ok := app.RespondPrompt(req.TransferID, req.Accept)
		writeJSON(w, map[string]bool{"resolved": ok})
	})

	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ComputerName   string `json:"computerName"`
			VisibilityMode string `json:"visibilityMode"`
			AutoAccept     bool   `json:"autoAccept"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		app.SaveSettings(req.ComputerName, req.VisibilityMode, req.AutoAccept)
		writeJSON(w, app.GetState())
	})

	addr := fmt.Sprintf("127.0.0.1:%d", preferredPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}

	srv := &http.Server{
		Handler:           guardLocalAPI(ln.Addr().String(), mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()

	return fmt.Sprintf("http://%s", ln.Addr().String()), nil
}

// launches the UI in an app window
func launchNativeAppWindow(url string) {
	switch runtime.GOOS {
	case "windows":
		edgePaths := []string{
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		}
		for _, p := range edgePaths {
			if _, err := os.Stat(p); err == nil {
				cmd := exec.Command(p, "--app="+url, "--window-size=1060,720")
				_ = cmd.Start()
				return
			}
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		chromeApp := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
		if _, err := os.Stat(chromeApp); err == nil {
			_ = exec.Command(chromeApp, "--app="+url, "--window-size=1060,720").Start()
			return
		}
		_ = exec.Command("open", url).Start()
	case "linux":
		_ = exec.Command("xdg-open", url).Start()
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// blocks other websites from using the local api: host has to match, origin has to match, and api calls need the X-HackDrop header
func guardLocalAPI(listenAddr string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != listenAddr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+listenAddr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if r.Header.Get("X-HackDrop") != "1" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.URL.Path != "/api/state" && r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// copies an uploaded file into its own subfolder so it keeps its real name and can't overwrite another file
func stageUploadedFile(fh *multipart.FileHeader, dir string) (string, error) {
	src, err := fh.Open()
	if err != nil {
		return "", err
	}
	defer src.Close()

	name := filepath.Base(fh.Filename)
	if name == "." || name == ".." || name == string(filepath.Separator) {
		name = "upload"
	}
	subDir, err := os.MkdirTemp(dir, "f")
	if err != nil {
		return "", err
	}
	dstPath := filepath.Join(subDir, name)
	dst, err := os.Create(dstPath)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return "", err
	}
	if err := dst.Close(); err != nil {
		return "", err
	}
	return dstPath, nil
}
