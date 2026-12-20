package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
	yaml "gopkg.in/yaml.v3"

	"dpanel/internal/collector"
	dbPkg "dpanel/internal/db"
)

var db *sql.DB
var templates *template.Template
var collectorClient *collector.Client

func main() {
	var err error
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "app.db"
	}
	db, err = sql.Open("sqlite3", dbPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := initDB(); err != nil {
		log.Fatal(err)
	}
	initCollector()

	templates = template.Must(template.ParseGlob("templates/*.html"))

	mux := http.NewServeMux()
	mux.HandleFunc("/", requireAuth(dashboardHandler))
	mux.HandleFunc("/dashboard", requireAuth(dashboardHandler))
	mux.HandleFunc("/topn", requireAuth(topnHandler))
	mux.HandleFunc("/dockerstats", requireAuth(dockerstatsHandler))
	mux.HandleFunc("/docker/stop", requireAuth(stopContainerHandler))
	mux.HandleFunc("/docker/rebuild", requireAuth(rebuildContainerHandler))
	mux.HandleFunc("/dockerfiles", requireAuth(dockerfilesHandler))
	mux.HandleFunc("/dockerfiles/add", requireAuth(addDockerfileHandler))
	mux.HandleFunc("/dockerfiles/delete", requireAuth(deleteDockerfileHandler))
	mux.HandleFunc("/dockerfiles/file", requireAuth(getDockerfileHandler))
	mux.HandleFunc("/dockerfiles/save", requireAuth(saveDockerfileHandler))
	// nginx configs
	mux.HandleFunc("/nginxconfigs", requireAuth(nginxConfigsHandler))
	mux.HandleFunc("/nginxconfigs/file", requireAuth(getNginxConfigHandler))
	mux.HandleFunc("/nginxconfigs/save", requireAuth(saveNginxConfigHandler))
	// container inspect page and API
	mux.HandleFunc("/container", requireAuth(containerPageHandler))
	mux.HandleFunc("/containerlogs", requireAuth(containerLogsHandler))
	mux.HandleFunc("/api/inspect", requireAuth(inspectAPIHandler))
	mux.HandleFunc("/drift", requireAuth(driftHandler))
	mux.HandleFunc("/drift/restart", requireAuth(restartDriftHandler))
	mux.HandleFunc("/authlog", requireAuth(authLogHandler))
	mux.HandleFunc("/users", requireAuth(usersHandler))
	mux.HandleFunc("/users/create", requireAuth(createUserHandler))
	mux.HandleFunc("/login", loginHandler)
	mux.HandleFunc("/logout", logoutHandler)
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	// CLI flag and env var for port (required)
	port := flag.Int("port", 0, "port to listen on (required)")
	flag.Parse()

	// allow PORT env var as fallback
	if *port == 0 {
		if p := os.Getenv("PORT"); p != "" {
			if v, err := strconv.Atoi(p); err == nil {
				*port = v
			}
		}
	}

	if *port == 0 {
		flag.Usage()
		log.Fatal("port is required: provide -port flag or set PORT env var")
	}

	addr := fmt.Sprintf(":%d", *port)
	log.Printf("listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

func initDB() error {
	schemaPath := os.Getenv("SCHEMA_PATH")
	if schemaPath == "" {
		schemaPath = "schema/schema.sql"
	}
	return dbPkg.EnsureSchema(db, schemaPath)
}

func initCollector() {
	sockPath := os.Getenv("COLLECTOR_SOCK")
	if sockPath == "" {
		sockPath = "/tmp/dpanel-collector.sock"
	}
	token := os.Getenv("COLLECTOR_TOKEN")
	if token == "" {
		tokenFile := os.Getenv("COLLECTOR_TOKEN_FILE")
		if tokenFile == "" {
			tokenFile = "/tmp/dpanel-collector.token"
		}
		if b, err := os.ReadFile(tokenFile); err == nil {
			token = strings.TrimSpace(string(b))
		}
	}
	collectorClient = collector.NewClient(sockPath, token)
	if timeoutStr := os.Getenv("EXEC_TIMEOUT_SEC"); timeoutStr != "" {
		if v, err := strconv.Atoi(timeoutStr); err == nil {
			collectorClient.SetTimeout(time.Duration(v) * time.Second)
		}
	}
}

// ---------------- session helper (simple HMAC-signed cookie) ----------------
func sessionKey() []byte {
	k := os.Getenv("SESSION_KEY")
	if k == "" {
		k = "default_dev_session_key_change_me"
	}
	return []byte(k)
}

func setSession(w http.ResponseWriter, userID int64) {
	expires := time.Now().Add(24 * time.Hour).Unix()
	payload := fmt.Sprintf("%d|%d", userID, expires)
	mac := hmac.New(sha256.New, sessionKey())
	mac.Write([]byte(payload))
	sig := mac.Sum(nil)
	token := base64.URLEncoding.EncodeToString([]byte(payload + "|" + base64.URLEncoding.EncodeToString(sig)))
	cookie := &http.Cookie{Name: "dpsess", Value: token, Path: "/", HttpOnly: true}
	http.SetCookie(w, cookie)
}

func clearSession(w http.ResponseWriter) {
	cookie := &http.Cookie{Name: "dpsess", Value: "", Path: "/", MaxAge: -1}
	http.SetCookie(w, cookie)
}

func getSession(r *http.Request) (int64, error) {
	c, err := r.Cookie("dpsess")
	if err != nil {
		return 0, err
	}
	raw, err := base64.URLEncoding.DecodeString(c.Value)
	if err != nil {
		return 0, err
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 3 {
		return 0, errors.New("invalid session format")
	}
	payload := parts[0] + "|" + parts[1]
	sigEncoded := parts[2]
	sig, err := base64.URLEncoding.DecodeString(sigEncoded)
	if err != nil {
		return 0, err
	}
	mac := hmac.New(sha256.New, sessionKey())
	mac.Write([]byte(payload))
	expected := mac.Sum(nil)
	if !hmac.Equal(sig, expected) {
		return 0, errors.New("invalid session signature")
	}
	// payload: userID|expires
	uid, _ := strconv.ParseInt(parts[0], 10, 64)
	exp, _ := strconv.ParseInt(parts[1], 10, 64)
	if time.Now().Unix() > exp {
		return 0, errors.New("session expired")
	}
	return uid, nil
}

// ---------------- middleware ----------------
func requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, err := getSession(r)
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r)
	}
}

// ---------------- handlers ----------------
func loginHandler(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{"title": "Login", "Error": nil}
	if r.Method == http.MethodGet {
		templates.ExecuteTemplate(w, "login.html", data)
		return
	}
	// POST
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	// if no users exist, allow ADMIN_PASSWORD env var to create admin
	var count int
	_ = db.QueryRow("SELECT COUNT(1) FROM users").Scan(&count)
	if count == 0 {
		// require ADMIN_PASSWORD
		adminPass := os.Getenv("ADMIN_PASSWORD")
		if adminPass == "" {
			http.Error(w, "no users and ADMIN_PASSWORD not set", http.StatusInternalServerError)
			return
		}
		if password == adminPass {
			// create admin user
			hashed, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
			res, err := db.Exec("INSERT INTO users (username, password, created_at) VALUES (?, ?, datetime('now'))", "admin", string(hashed))
			if err != nil {
				http.Error(w, "failed to create admin user", http.StatusInternalServerError)
				return
			}
			id, _ := res.LastInsertId()
			setSession(w, id)
			http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
			return
		}
		data["Error"] = fmt.Sprintf("invalid admin password.")
		templates.ExecuteTemplate(w, "login.html", data)
		return
	}

	// normal login flow: find user by username
	var id int64
	var hash string
	err := db.QueryRow("SELECT id, password FROM users WHERE username = ?", username).Scan(&id, &hash)
	if err != nil {
		templates.ExecuteTemplate(w, "login.html", map[string]string{"Error": "invalid credentials"})
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		templates.ExecuteTemplate(w, "login.html", map[string]string{"Error": "invalid credentials"})
		return
	}
	setSession(w, id)
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	clearSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func execCmdCombinedOutput(name string, args ...string) ([]byte, error) {
	timeout := 30 * time.Second
	if t := os.Getenv("EXEC_TIMEOUT_SEC"); t != "" {
		if v, err := strconv.Atoi(t); err == nil {
			timeout = time.Duration(v) * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func execCmdOutput(name string, args ...string) ([]byte, error) {
	timeout := 30 * time.Second
	if t := os.Getenv("EXEC_TIMEOUT_SEC"); t != "" {
		if v, err := strconv.Atoi(t); err == nil {
			timeout = time.Duration(v) * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

func runDF(ctx context.Context) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.DF(ctx)
		if err == nil {
			return out, nil
		}
		log.Printf("collector DF failed: %v, using direct execution", err)
	}
	out, err := execCmdCombinedOutput("df", "-H")
	return string(out), err
}

func runTop(ctx context.Context) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.Top(ctx)
		if err == nil {
			return out, nil
		}
		log.Printf("collector Top failed: %v, using direct execution", err)
	}
	out, err := execCmdCombinedOutput("top", "-b", "-n", "1")
	return string(out), err
}

func runDockerStats(ctx context.Context) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.DockerStats(ctx)
		if err == nil {
			return out, nil
		}
		log.Printf("collector DockerStats failed: %v, using direct execution", err)
	}
	format := "{{.Container}}|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}|{{.PIDs}}"
	out, err := execCmdCombinedOutput("docker", "stats", "--no-stream", "--format", format)
	return string(out), err
}

func runDockerInspect(ctx context.Context, id string) ([]byte, error) {
	if collectorClient != nil {
		out, err := collectorClient.DockerInspect(ctx, id)
		if err == nil {
			return out, nil
		}
		log.Printf("collector DockerInspect failed: %v, using direct execution", err)
	}
	return execCmdCombinedOutput("docker", "inspect", id)
}

func runDockerLogs(ctx context.Context, id string, tail int) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.DockerLogs(ctx, id, tail)
		if err == nil {
			return out, nil
		}
		log.Printf("collector DockerLogs failed: %v, using direct execution", err)
	}
	out, err := execCmdCombinedOutput("docker", "logs", "--tail", strconv.Itoa(tail), id)
	return string(out), err
}

func runDockerStop(ctx context.Context, id string) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.DockerStop(ctx, id)
		if err == nil {
			return out, nil
		}
		log.Printf("collector DockerStop failed: %v, using direct execution", err)
	}
	out, err := execCmdCombinedOutput("docker", "stop", id)
	return string(out), err
}

func runComposeServices(ctx context.Context, path string) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.ComposeServices(ctx, path)
		if err == nil {
			return out, nil
		}
		log.Printf("collector ComposeServices failed: %v, using direct execution", err)
	}
	out, err := execCmdOutput("docker", "compose", "-f", path, "config", "--services")
	return string(out), err
}

func runComposePS(ctx context.Context, path string) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.ComposePS(ctx, path)
		if err == nil {
			return out, nil
		}
		log.Printf("collector ComposePS failed: %v, using direct execution", err)
	}
	out, err := execCmdOutput("docker", "compose", "-f", path, "ps", "-a", "--format", "json")
	return string(out), err
}

func runComposeUp(ctx context.Context, path string, service string) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.ComposeUp(ctx, path, service)
		if err == nil {
			return out, nil
		}
		log.Printf("collector ComposeUp failed: %v, using direct execution", err)
	}
	out, err := execCmdCombinedOutput("docker", "compose", "-f", path, "up", "-d", service)
	return string(out), err
}

func runComposeRebuild(ctx context.Context, path string, service string) (string, error) {
	if collectorClient != nil {
		out, err := collectorClient.ComposeRebuild(ctx, path, service)
		if err == nil {
			return out, nil
		}
		log.Printf("collector ComposeRebuild failed: %v, using direct execution", err)
	}
	timeout := 5 * time.Minute
	if t := os.Getenv("EXEC_TIMEOUT_SEC"); t != "" {
		if v, err := strconv.Atoi(t); err == nil {
			timeout = time.Duration(v) * time.Second
		}
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "docker", "compose", "-f", path, "up", "-d", "--build", service).CombinedOutput()
	return string(out), err
}

func runAuthLog(ctx context.Context, lines int) ([]string, error) {
	if collectorClient != nil {
		entries, err := collectorClient.AuthLog(ctx, lines)
		if err == nil {
			return entries, nil
		}
		log.Printf("collector AuthLog failed: %v, using direct execution", err)
	}
	b, err := os.ReadFile("/var/log/auth.log")
	if err != nil {
		return nil, err
	}
	allLines := strings.Split(strings.TrimSpace(string(b)), "\n")
	start := 0
	if len(allLines) > lines {
		start = len(allLines) - lines
	}
	var result []string
	for i := len(allLines) - 1; i >= start; i-- {
		if ln := strings.TrimSpace(allLines[i]); ln != "" {
			result = append(result, ln)
		}
	}
	return result, nil
}

func dashboardHandler(w http.ResponseWriter, r *http.Request) {
	out, err := runDF(r.Context())
	df := out
	if err != nil {
		df = fmt.Sprintf("error running df: %v\n%s", err, df)
	}
	data := map[string]any{"title": "Dashboard", "DF": df}
	templates.ExecuteTemplate(w, "dashboard.html", data)
}

func topnHandler(w http.ResponseWriter, r *http.Request) {
	out, err := runTop(r.Context())
	top := out
	if err != nil {
		top = fmt.Sprintf("error running top: %v\n%s", err, top)
	}
	data := map[string]any{"title": "TopN", "Command": "top -b -n 1", "Output": top}
	err = templates.ExecuteTemplate(w, "output.html", data)
	if err != nil {
		fmt.Println("error:", err)
	}
}

func dockerstatsHandler(w http.ResponseWriter, r *http.Request) {
	type DS struct {
		Container string
		Name      string
		CPU       string
		MemUsage  string
		MemPerc   string
		NetIO     string
		BlockIO   string
		PIDs      string
	}
	var stats []DS
	format := "{{.Container}}|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}|{{.PIDs}}"
	out, err := runDockerStats(r.Context())
	data := map[string]any{"title": "Docker Stats", "Command": "docker stats --no-stream --format '" + format + "'", "Output": out, "Error": nil, "list": stats}
	if err != nil {
		fmt.Println("error:", err)
		data["Error"] = fmt.Sprintf("error running docker stats: %v\n%s", err, out)
		templates.ExecuteTemplate(w, "dockerstats.html", data)
		return
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		parts := strings.SplitN(ln, "|", 8)
		if len(parts) < 8 {
			continue
		}
		stats = append(stats, DS{Container: parts[0], Name: parts[1], CPU: parts[2], MemUsage: parts[3], MemPerc: parts[4], NetIO: parts[5], BlockIO: parts[6], PIDs: parts[7]})
	}
	data["list"] = stats
	err = templates.ExecuteTemplate(w, "dockerstats.html", data)
	if err != nil {
		fmt.Println("error:", err)
	}
}

// container page: shows UI and will fetch inspect data via JS
func containerPageHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "missing container id", http.StatusBadRequest)
		return
	}
	data := map[string]any{"title": "Container Inspect", "ID": id}
	templates.ExecuteTemplate(w, "container.html", data)
}

// API: run `docker inspect <id>` and return JSON
func inspectAPIHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	out, err := runDockerInspect(r.Context(), id)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, fmt.Sprintf("error running docker inspect: %v\n%s", err, string(out)), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// container logs page: run `docker logs <id>` and render using output template
func containerLogsHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "missing container id", http.StatusBadRequest)
		return
	}
	out, err := runDockerLogs(r.Context(), id, 200)
	data := map[string]any{"title": "Container Logs", "Command": "docker logs --tail 200 " + id, "Output": out}
	if err != nil {
		data["Output"] = fmt.Sprintf("error running docker logs: %v\n%s", err, out)
	}
	templates.ExecuteTemplate(w, "output.html", data)
}

// stop a running container by id
func stopContainerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var id string
	// prefer form value
	id = r.FormValue("id")
	if id == "" {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
			http.Error(w, "missing id", http.StatusBadRequest)
			return
		}
		id = req.ID
	}
	out, err := runDockerStop(r.Context(), id)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, fmt.Sprintf("error stopping container: %v\n%s", err, out), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "output": out})
}

func extractComposeInfoFromInspect(inspectJSON []byte) (string, string, error) {
	var inspected []struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
	}
	if err := json.Unmarshal(inspectJSON, &inspected); err != nil {
		return "", "", fmt.Errorf("failed to parse docker inspect output: %w", err)
	}
	if len(inspected) == 0 {
		return "", "", errors.New("container not found in inspect output")
	}

	labels := inspected[0].Config.Labels
	configFiles := strings.TrimSpace(labels["com.docker.compose.project.config_files"])
	service := strings.TrimSpace(labels["com.docker.compose.service"])
	if configFiles == "" || service == "" {
		return "", "", errors.New("container is not managed by docker compose (missing compose labels)")
	}

	composePath := ""
	for _, part := range strings.Split(configFiles, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			composePath = trimmed
			break
		}
	}
	if composePath == "" {
		return "", "", errors.New("container compose config file path is empty")
	}
	if !filepath.IsAbs(composePath) {
		if workingDir := strings.TrimSpace(labels["com.docker.compose.project.working_dir"]); workingDir != "" {
			composePath = filepath.Join(workingDir, composePath)
		}
	}
	return composePath, service, nil
}

// rebuild a running compose-managed container by id
func rebuildContainerHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
			http.Error(w, "missing id", http.StatusBadRequest)
			return
		}
		id = strings.TrimSpace(req.ID)
	}
	if err := collector.ValidateIdentifier(id); err != nil {
		http.Error(w, "invalid container id: "+err.Error(), http.StatusBadRequest)
		return
	}

	inspectOut, err := runDockerInspect(r.Context(), id)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, fmt.Sprintf("error inspecting container: %v\n%s", err, string(inspectOut)), http.StatusInternalServerError)
		return
	}

	composePath, service, err := extractComposeInfoFromInspect(inspectOut)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := collector.ValidateComposePath(composePath); err != nil {
		http.Error(w, "invalid compose path: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := collector.ValidateIdentifier(service); err != nil {
		http.Error(w, "invalid compose service: "+err.Error(), http.StatusBadRequest)
		return
	}

	out, err := runComposeRebuild(r.Context(), composePath, service)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, fmt.Sprintf("error rebuilding container: %v\n%s", err, out), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"ok":      true,
		"output":  out,
		"path":    composePath,
		"service": service,
	})
}

func usersHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT id, username, created_at FROM users ORDER BY id DESC")
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	type U struct {
		ID                int
		Username, Created string
	}
	var list []U
	for rows.Next() {
		var u U
		rows.Scan(&u.ID, &u.Username, &u.Created)
		list = append(list, u)
	}
	data := map[string]any{"title": "Users", "list": list}
	templates.ExecuteTemplate(w, "users.html", data)
}

func createUserHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == "" || password == "" {
		http.Error(w, "username and password required", http.StatusBadRequest)
		return
	}
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		http.Error(w, "failed to hash password", http.StatusInternalServerError)
		return
	}
	_, err = db.Exec("INSERT INTO users (username, password, created_at) VALUES (?, ?, datetime('now'))", username, string(hashed))
	if err != nil {
		http.Error(w, "failed to create user: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// ---------------- docker files handlers ----------------
func dockerfilesHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT id, path, created_at FROM docker_files ORDER BY id DESC")
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	type DF struct {
		ID      int
		Path    string
		Created string
	}
	var list []DF
	for rows.Next() {
		var d DF
		rows.Scan(&d.ID, &d.Path, &d.Created)
		list = append(list, d)
	}
	data := map[string]any{"title": "Docker Files", "list": list}
	templates.ExecuteTemplate(w, "dockerfiles.html", data)
}

func addDockerfileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
		return
	}
	path := strings.TrimSpace(r.FormValue("path"))
	if path == "" {
		http.Error(w, "path is required", http.StatusBadRequest)
		return
	}
	// check file exists
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		http.Error(w, "file does not exist at given path", http.StatusBadRequest)
		return
	}
	// avoid duplicates
	var count int
	_ = db.QueryRow("SELECT COUNT(1) FROM docker_files WHERE path = ?", path).Scan(&count)
	if count > 0 {
		http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
		return
	}
	_, err = db.Exec("INSERT INTO docker_files (path, created_at) VALUES (?, datetime('now'))", path)
	if err != nil {
		http.Error(w, "failed to add record: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
}

func deleteDockerfileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
		return
	}
	idStr := r.FormValue("id")
	if idStr == "" {
		http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
		return
	}
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
		return
	}
	_, err = db.Exec("DELETE FROM docker_files WHERE id = ?", id)
	if err != nil {
		http.Error(w, "failed to delete: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/dockerfiles", http.StatusSeeOther)
}

// return file content as JSON {path, content}
func getDockerfileHandler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		http.Error(w, "missing path", http.StatusBadRequest)
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "failed to read file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"path": path, "content": string(b)})
}

// save file after validating YAML
func saveDockerfileHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Path == "" {
		http.Error(w, "path required", http.StatusBadRequest)
		return
	}
	var v any
	if err := yaml.Unmarshal([]byte(req.Content), &v); err != nil {
		http.Error(w, "yaml validation error: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := os.WriteFile(req.Path, []byte(req.Content), 0644); err != nil {
		http.Error(w, "failed to save file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// ---------------- nginx configs handlers ----------------
func nginxConfigsHandler(w http.ResponseWriter, r *http.Request) {
	dir := "/etc/nginx/sites-enabled"
	entries, err := os.ReadDir(dir)
	if err != nil {
		http.Error(w, "failed to read nginx directory: "+err.Error(), http.StatusInternalServerError)
		return
	}
	type NginxFile struct {
		Name string
		Path string
	}
	var list []NginxFile
	for _, entry := range entries {
		if !entry.IsDir() {
			list = append(list, NginxFile{
				Name: entry.Name(),
				Path: dir + "/" + entry.Name(),
			})
		}
	}
	data := map[string]any{"title": "Nginx Configurations", "list": list}
	templates.ExecuteTemplate(w, "nginxconfigs.html", data)
}

// return nginx config file content as JSON {path, content}
func getNginxConfigHandler(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if path == "" {
		http.Error(w, "missing path", http.StatusBadRequest)
		return
	}
	// security: only allow files in /etc/nginx/sites-enabled
	if !strings.HasPrefix(path, "/etc/nginx/sites-enabled/") {
		http.Error(w, "invalid path", http.StatusForbidden)
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "failed to read file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"path": path, "content": string(b)})
}

// save nginx config file
func saveNginxConfigHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Path == "" {
		http.Error(w, "path required", http.StatusBadRequest)
		return
	}
	// security: only allow files in /etc/nginx/sites-enabled
	if !strings.HasPrefix(req.Path, "/etc/nginx/sites-enabled/") {
		http.Error(w, "invalid path", http.StatusForbidden)
		return
	}
	if err := os.WriteFile(req.Path, []byte(req.Content), 0644); err != nil {
		http.Error(w, "failed to save file: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// ---------------- auth log handler ----------------
func authLogHandler(w http.ResponseWriter, r *http.Request) {
	lines, err := runAuthLog(r.Context(), 100)
	if err != nil {
		lines = []string{fmt.Sprintf("error reading log: %v", err)}
	}
	data := map[string]any{"title": "Auth Log", "list": lines}
	templates.ExecuteTemplate(w, "authlog.html", data)
}

// ---------------- drift handlers ----------------
func driftHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query("SELECT path FROM docker_files")
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type DriftItem struct {
		Path    string
		Service string
	}
	var drifts []DriftItem

	for rows.Next() {
		var path string
		rows.Scan(&path)

		// get services (only stdout to avoid warnings in stderr)
		out, err := runComposeServices(r.Context(), path)
		if err != nil {
			continue // skip on error
		}
		services := strings.Split(strings.TrimSpace(out), "\n")

		// get ps -a
		out, err = runComposePS(r.Context(), path)
		if err != nil {
			continue
		}

		runningServices := make(map[string]bool)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		for _, ln := range lines {
			if strings.TrimSpace(ln) == "" {
				continue
			}
			var cInfo struct {
				Service string `json:"Service"`
				State   string `json:"State"`
			}
			if err := json.Unmarshal([]byte(ln), &cInfo); err == nil {
				if cInfo.State == "running" {
					runningServices[cInfo.Service] = true
				}
			}
		}

		for _, s := range services {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if !runningServices[s] {
				drifts = append(drifts, DriftItem{Path: path, Service: s})
			}
		}
	}

	data := map[string]any{"title": "Drift", "list": drifts}
	templates.ExecuteTemplate(w, "drift.html", data)
}

func restartDriftHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := r.FormValue("path")
	service := r.FormValue("service")
	if path == "" || service == "" {
		http.Error(w, "path and service required", http.StatusBadRequest)
		return
	}

	// verify path exists in our db to prevent arbitrary path execution
	var count int
	_ = db.QueryRow("SELECT COUNT(1) FROM docker_files WHERE path = ?", path).Scan(&count)
	if count == 0 {
		http.Error(w, "invalid path", http.StatusForbidden)
		return
	}

	out, err := runComposeUp(r.Context(), path, service)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		http.Error(w, fmt.Sprintf("error starting service: %v\n%s", err, out), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "output": out})
}
