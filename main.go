// Dashboard web local para verificar criptografía post-cuántica.
//
// Solo escucha en 127.0.0.1: el servidor abre conexiones a los hosts que se le
// indiquen, por lo que no debe exponerse a la red sin autenticación.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var page []byte

const (
	maxURLs    = 10000
	maxBody    = 2 << 20 // bytes
	maxWorkers = 100
	maxJobs    = 20 // análisis conservados en memoria
)

type job struct {
	total  int
	cancel context.CancelFunc

	mu        sync.Mutex
	results   []Result // en orden de término
	finished  bool
	cancelled bool
}

type snapshot struct {
	Total     int      `json:"total"`
	Checked   int      `json:"revisados"`
	Finished  bool     `json:"terminado"`
	Cancelled bool     `json:"cancelado"`
	Results   []Result `json:"resultados"`
}

func startJob(urls []string, workers int, timeout time.Duration) *job {
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{total: len(urls), cancel: cancel}

	pending := make(chan int)
	var group sync.WaitGroup
	for range min(workers, len(urls)) {
		group.Go(func() {
			for i := range pending {
				// Cancelar detiene la cola; los sitios ya iniciados terminan.
				result := Check(context.Background(), urls[i], timeout)
				result.Index = i
				j.mu.Lock()
				j.results = append(j.results, result)
				j.mu.Unlock()
			}
		})
	}
	go func() {
		defer cancel()
	dispatch:
		for i := range urls {
			if ctx.Err() != nil {
				break
			}
			select {
			case pending <- i:
			case <-ctx.Done():
				break dispatch
			}
		}
		close(pending)
		group.Wait()
		j.mu.Lock()
		j.finished = true
		j.mu.Unlock()
	}()
	return j
}

func (j *job) stop() {
	j.mu.Lock()
	j.cancelled = !j.finished
	j.mu.Unlock()
	j.cancel()
}

func (j *job) snapshot(since int) snapshot {
	j.mu.Lock()
	defer j.mu.Unlock()
	since = min(max(since, 0), len(j.results))
	return snapshot{
		Total:     j.total,
		Checked:   len(j.results),
		Finished:  j.finished,
		Cancelled: j.cancelled,
		Results:   append([]Result{}, j.results[since:]...),
	}
}

type store struct {
	mu    sync.Mutex
	jobs  map[string]*job
	order []string
}

func (s *store) add(urls []string, workers int, timeout time.Duration) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.order) >= maxJobs {
		removed := false
		for i, id := range s.order {
			if s.jobs[id].snapshot(0).Finished {
				delete(s.jobs, id)
				s.order = append(s.order[:i], s.order[i+1:]...)
				removed = true
				break
			}
		}
		if !removed {
			return "", errors.New("demasiados análisis en curso")
		}
	}
	id := rand.Text()
	s.jobs[id] = startJob(urls, workers, timeout)
	s.order = append(s.order, id)
	return id, nil
}

func (s *store) get(id string) *job {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jobs[id]
}

// cleanURLs descarta vacíos, comentarios, duplicados y la cabecera "url".
func cleanURLs(lines []string) ([]string, error) {
	seen := map[string]bool{}
	var urls []string
	for i, line := range lines {
		line = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "\ufeff")), `"`)
		if line == "" || strings.HasPrefix(line, "#") || seen[line] || (i == 0 && strings.EqualFold(line, "url")) {
			continue
		}
		seen[line] = true
		urls = append(urls, line)
	}
	if len(urls) == 0 {
		return nil, errors.New("la lista de URLs está vacía")
	}
	if len(urls) > maxURLs {
		return nil, fmt.Errorf("máximo %d URLs por análisis", maxURLs)
	}
	return urls, nil
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}

func newHandler(port int) http.Handler {
	s := &store{jobs: map[string]*job{}}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})

	mux.HandleFunc("POST /api/jobs", func(w http.ResponseWriter, r *http.Request) {
		request := struct {
			URLs    []string `json:"urls"`
			Workers int      `json:"hilos"`
			Timeout float64  `json:"timeout"`
		}{Workers: 10, Timeout: 8}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&request); err != nil {
			fail(w, http.StatusBadRequest, "petición inválida o demasiado grande")
			return
		}
		urls, err := cleanURLs(request.URLs)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		workers := min(max(request.Workers, 1), maxWorkers)
		seconds := min(max(request.Timeout, 1), 60)
		id, err := s.add(urls, workers, time.Duration(seconds*float64(time.Second)))
		if err != nil {
			fail(w, http.StatusTooManyRequests, err.Error())
			return
		}
		reply(w, http.StatusCreated, map[string]string{"id": id})
	})

	mux.HandleFunc("GET /api/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		j := s.get(r.PathValue("id"))
		if j == nil {
			fail(w, http.StatusNotFound, "análisis no encontrado")
			return
		}
		since, _ := strconv.Atoi(r.URL.Query().Get("desde"))
		reply(w, http.StatusOK, j.snapshot(since))
	})

	mux.HandleFunc("POST /api/jobs/{id}/cancelar", func(w http.ResponseWriter, r *http.Request) {
		j := s.get(r.PathValue("id"))
		if j == nil {
			fail(w, http.StatusNotFound, "análisis no encontrado")
			return
		}
		j.stop()
		reply(w, http.StatusOK, map[string]bool{"ok": true})
	})

	return guard(port, mux)
}

// guard protege el servidor local contra otras páginas abiertas en el navegador.
func guard(port int, next http.Handler) http.Handler {
	allowed := map[string]bool{
		fmt.Sprintf("127.0.0.1:%d", port): true,
		fmt.Sprintf("localhost:%d", port): true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !allowed[r.Host] { // DNS rebinding
			fail(w, http.StatusForbidden, "Host no permitido")
			return
		}
		if r.Method == http.MethodPost { // CSRF: un formulario no puede enviar JSON
			kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if kind != "application/json" {
				fail(w, http.StatusUnsupportedMediaType, "se requiere application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func openBrowser(address string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	case "darwin":
		cmd = exec.Command("open", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if err := cmd.Start(); err != nil {
		log.Printf("no se pudo abrir el navegador: %v", err)
	}
}

func main() {
	port := flag.Int("puerto", 8000, "puerto local")
	noOpen := flag.Bool("no-abrir", false, "no abrir el navegador")
	flag.Parse()

	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatalf("no se pudo usar el puerto %d: %v", *port, err)
	}
	address := fmt.Sprintf("http://127.0.0.1:%d", *port)
	log.Printf("Dashboard en %s  (Ctrl+C para salir)", address)
	if !*noOpen {
		openBrowser(address)
	}
	server := &http.Server{Handler: newHandler(*port), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.Serve(listener))
}
