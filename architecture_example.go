// =============================================================================
// HIGH-LEVEL ARCHITECTURE SKETCH — File Scanning Service (Go)
//
// This is NOT production code. It shows structure, interfaces, and wiring.
// Real implementations would split these into separate packages.
// =============================================================================

package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/confluentinc/confluent-kafka-go/v2/kafka"
	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.uber.org/zap"
)

// =============================================================================
// SECTION 1: CONFIGURATION
// =============================================================================

type Config struct {
	MongoURI      string
	MongoDB       string
	S3Endpoint    string
	S3Bucket      string
	KafkaBrokers  string
	CGPrefix      string // consumer group prefix, e.g. "prod"
	KafkaMaxRetry int

	// Per-topic worker counts — loaded as WORKER_COUNT_<TOPIC>=N
	WorkerCounts map[string]int

	OpswatAPIURL string
	OpswatAPIKey string

	ClamdHost string
	ClamdPort int

	StaleScanThresholdSeconds int
	StaleScanJobIntervalSecs  int

	LogLevel  string // "debug", "info", "warn", "error"
	LogFormat string // "json" (default) or "text"

	ArchiveEncryptionKey string
}

// =============================================================================
// SECTION 2: DOMAIN MODELS
// =============================================================================

type FileRecord struct {
	ID              primitive.ObjectID `bson:"_id"`
	FileName        string             `bson:"file_name"`
	StorageKey      string             `bson:"storage_key"`
	Bucket          string             `bson:"bucket"`
	ContentType     string             `bson:"content_type"`
	SizeBytes       int64              `bson:"size_bytes"`
	IsArchive       bool               `bson:"is_archive"`
	ArchivePassword *string            `bson:"archive_password"` // encrypted
	UploadedAt      time.Time          `bson:"uploaded_at"`
}

type ScanStatus string
type ScanVerdict string

const (
	ScanStatusPending          ScanStatus = "pending"
	ScanStatusInProgress       ScanStatus = "in_progress"
	ScanStatusAwaitingExternal ScanStatus = "awaiting_external"
	ScanStatusCompleted        ScanStatus = "completed"
	ScanStatusFailed           ScanStatus = "failed"
)

const (
	VerdictClean    ScanVerdict = "clean"
	VerdictInfected ScanVerdict = "infected"
	VerdictError    ScanVerdict = "error"
	VerdictUnknown  ScanVerdict = "unknown"
)

type ProviderResult struct {
	Provider    string                 `bson:"provider"`
	StartedAt   time.Time              `bson:"started_at"`
	CompletedAt *time.Time             `bson:"completed_at"`
	Status      string                 `bson:"status"` // "ok", "warn", "error"
	Detail      map[string]interface{} `bson:"detail"`
}

type ScanRecord struct {
	ID                      primitive.ObjectID `bson:"_id"`
	FileID                  primitive.ObjectID `bson:"file_id"`
	CreatedAt               time.Time          `bson:"created_at"`
	CurrentProvider         string             `bson:"current_provider"`
	CurrentProviderStarted  time.Time          `bson:"current_provider_started_at"`
	Status                  ScanStatus         `bson:"status"`
	Verdict                 *ScanVerdict       `bson:"verdict"`
	ProviderResults         []ProviderResult   `bson:"provider_results"`
	RetryCount              int                `bson:"retry_count"`
	NextProviderScheduledAt *time.Time         `bson:"next_provider_scheduled_at"`
}

// =============================================================================
// SECTION 3: KAFKA MESSAGE ENVELOPE
// =============================================================================

type ScanMessage struct {
	ScanID     string    `json:"scan_id"`
	FileID     string    `json:"file_id"`
	Provider   string    `json:"provider"`
	Attempt    int       `json:"attempt"`
	ProducedAt time.Time `json:"produced_at"`

	// Provider-specific extras — each provider embeds what it needs
	ExtraPayload map[string]interface{} `json:"extra,omitempty"`
}

// Topic constants — single source of truth
const (
	TopicInitScan         = "init-scan"
	TopicFileTypeScan     = "file-type-scan"
	TopicOpswatScanInit   = "opswat-scan-init"
	TopicOpswatScanResult = "opswat-scan-result"
	TopicClamScanInit     = "clam-scan-init"
	TopicClamScanResult   = "clam-scan-result"
	TopicFinalizeScan     = "finalize-scan"
)

// =============================================================================
// SECTION 4: METRICS
// =============================================================================

type Metrics struct {
	// File receive
	FileReceiveTotal    *prometheus.CounterVec
	FileReceiveDuration prometheus.ObserverVec
	S3UploadDuration    prometheus.ObserverVec

	// Per-provider
	ProviderRunsTotal    *prometheus.CounterVec
	ProviderDuration     prometheus.ObserverVec

	// Kafka
	KafkaProduceTotal *prometheus.CounterVec
	KafkaConsumeTotal *prometheus.CounterVec
	KafkaRetryTotal   *prometheus.CounterVec

	// Stale scan recovery
	StaleDetectedTotal  prometheus.Counter
	StaleRecoveredTotal prometheus.Counter

	// Scan-level
	ScanFinalizedTotal *prometheus.CounterVec
	ScanDuration       prometheus.ObserverVec

	// External scanners
	ExternalScannerDuration *prometheus.HistogramVec
}

func NewMetrics(reg *prometheus.Registry) *Metrics {
	m := &Metrics{
		FileReceiveTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "file_receive_total",
			Help: "Files received via HTTP",
		}, []string{"status"}),

		FileReceiveDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "file_receive_duration_seconds",
			Help:    "End-to-end HTTP handler duration",
			Buckets: prometheus.DefBuckets,
		}, []string{"status"}),

		ProviderRunsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "scan_provider_runs_total",
			Help: "Provider executions",
		}, []string{"provider", "status"}),

		ProviderDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "scan_provider_duration_seconds",
			Help:    "Provider execution duration",
			Buckets: prometheus.DefBuckets,
		}, []string{"provider"}),

		KafkaProduceTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "scan_kafka_produce_total",
		}, []string{"topic", "status"}),

		KafkaConsumeTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "scan_kafka_consume_total",
		}, []string{"topic"}),

		KafkaRetryTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "scan_kafka_retry_total",
		}, []string{"topic"}),

		StaleDetectedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "scan_stale_detected_total",
		}),

		StaleRecoveredTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "scan_stale_recovered_total",
		}),

		ScanFinalizedTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "scan_finalized_total",
		}, []string{"verdict"}),

		ScanDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "scan_duration_seconds",
			Help:    "Total scan duration from creation to finalization",
			Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 600},
		}, []string{}),

		ExternalScannerDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "external_scanner_request_duration_seconds",
			Buckets: prometheus.DefBuckets,
		}, []string{"scanner", "operation"}),
	}

	// Register all metrics
	reg.MustRegister(
		m.FileReceiveTotal,
		m.ProviderRunsTotal,
		m.ProviderDuration,
		m.KafkaProduceTotal,
		m.KafkaConsumeTotal,
		m.KafkaRetryTotal,
		m.StaleDetectedTotal,
		m.StaleRecoveredTotal,
		m.ScanFinalizedTotal,
		m.ScanDuration,
		m.ExternalScannerDuration,
	)
	return m
}

// =============================================================================
// SECTION 5: PROVIDER INTERFACE
// =============================================================================

// Dependencies is the shared bag of infrastructure passed to every provider.
// Providers should only use what they need (Dependency Inversion).
type Dependencies struct {
	DB      *mongo.Database
	S3      S3Client       // interface — see §6
	Kafka   KafkaProducer  // interface — see §6
	Metrics *Metrics
	Log     *zap.Logger
	Config  *Config
}

// Provider is the contract every scan step must satisfy.
// Process receives a message, does its work, persists results,
// and schedules the next step — all within a single call.
// The caller (consumer worker) commits the Kafka offset only if
// Process returns nil.
type Provider interface {
	Name() string
	InputTopic() string
	Process(ctx context.Context, msg ScanMessage, deps Dependencies) error
}

// =============================================================================
// SECTION 6: INTERFACE STUBS (S3, Kafka)
// =============================================================================

type S3Client interface {
	Upload(ctx context.Context, bucket, key string, body []byte, contentType string) error
	Download(ctx context.Context, bucket, key string) ([]byte, error)
	Delete(ctx context.Context, bucket, key string) error
}

type KafkaProducer interface {
	Publish(ctx context.Context, topic string, msg ScanMessage) error
}

// =============================================================================
// SECTION 7: PROVIDER IMPLEMENTATIONS (sketches)
// =============================================================================

// --- InitScanProvider --------------------------------------------------------

type InitScanProvider struct{}

func (p *InitScanProvider) Name() string       { return "InitScanProvider" }
func (p *InitScanProvider) InputTopic() string { return TopicInitScan }

func (p *InitScanProvider) Process(ctx context.Context, msg ScanMessage, deps Dependencies) error {
	log := deps.Log.With(zap.String("scan_id", msg.ScanID), zap.String("provider", p.Name()))
	start := time.Now()

	log.Info("provider started")
	defer func() {
		deps.Metrics.ProviderDuration.WithLabelValues(p.Name()).Observe(time.Since(start).Seconds())
	}()

	// 1. Verify file and scan records exist and are consistent
	// ... (DB lookup omitted for brevity)

	// 2. Mark scan as in-progress
	// ... (DB update omitted)

	// 3. Schedule next provider — DB write then Kafka publish
	next := ScanMessage{
		ScanID: msg.ScanID, FileID: msg.FileID,
		Provider: "FileTypeScanProvider", Attempt: 1,
		ProducedAt: time.Now(),
	}
	if err := publishWithRecord(ctx, TopicFileTypeScan, next, deps); err != nil {
		log.Error("failed to schedule next provider", zap.Error(err))
		deps.Metrics.ProviderRunsTotal.WithLabelValues(p.Name(), "error").Inc()
		return err
	}

	log.Info("provider completed", zap.String("next", "FileTypeScanProvider"))
	deps.Metrics.ProviderRunsTotal.WithLabelValues(p.Name(), "success").Inc()
	return nil
}

// --- FileTypeScanProvider ----------------------------------------------------

type FileTypeScanProvider struct{}

func (p *FileTypeScanProvider) Name() string       { return "FileTypeScanProvider" }
func (p *FileTypeScanProvider) InputTopic() string { return TopicFileTypeScan }

func (p *FileTypeScanProvider) Process(ctx context.Context, msg ScanMessage, deps Dependencies) error {
	log := deps.Log.With(zap.String("scan_id", msg.ScanID), zap.String("provider", p.Name()))
	start := time.Now()
	log.Info("provider started")

	defer func() {
		deps.Metrics.ProviderDuration.WithLabelValues(p.Name()).Observe(time.Since(start).Seconds())
	}()

	// 1. Fetch file record from DB
	// 2. Download file from S3
	// 3. Check magic bytes against declared extension
	// 4. Persist result to scan.provider_results
	// 5. Schedule OpswatScanInitProvider

	if err := publishWithRecord(ctx, TopicOpswatScanInit, ScanMessage{
		ScanID: msg.ScanID, FileID: msg.FileID,
		Provider: "OpswatScanInitProvider", Attempt: 1, ProducedAt: time.Now(),
	}, deps); err != nil {
		deps.Metrics.ProviderRunsTotal.WithLabelValues(p.Name(), "error").Inc()
		return err
	}

	log.Info("provider completed", zap.String("next", "OpswatScanInitProvider"))
	deps.Metrics.ProviderRunsTotal.WithLabelValues(p.Name(), "success").Inc()
	return nil
}

// --- OpswatScanInitProvider --------------------------------------------------

type OpswatScanInitProvider struct{}

func (p *OpswatScanInitProvider) Name() string       { return "OpswatScanInitProvider" }
func (p *OpswatScanInitProvider) InputTopic() string { return TopicOpswatScanInit }

func (p *OpswatScanInitProvider) Process(ctx context.Context, msg ScanMessage, deps Dependencies) error {
	log := deps.Log.With(zap.String("scan_id", msg.ScanID), zap.String("provider", p.Name()))
	log.Info("provider started")

	extStart := time.Now()
	// 1. Download file bytes from S3
	// 2. Submit to Opswat API → get back opswatJobID
	opswatJobID := "<opswat-job-id>" // placeholder
	deps.Metrics.ExternalScannerDuration.WithLabelValues("opswat", "submit").Observe(time.Since(extStart).Seconds())

	// 3. Persist opswatJobID to scan record + set status = awaiting_external
	// ... DB write

	// 4. Write a "delayed pending job" record so the poll job can pick it up.
	//    This is the DB-side fallback; the webhook will trigger immediately.
	// ... DB write of pending_external_jobs document

	log.Info("opswat job submitted",
		zap.String("opswat_job_id", opswatJobID),
		zap.String("note", "result will arrive via webhook or poll job"),
	)
	deps.Metrics.ProviderRunsTotal.WithLabelValues(p.Name(), "success").Inc()
	// NOTE: We do NOT write to Kafka here. The result topic is written either by:
	//   a) the webhook handler (§4.3) when Opswat calls back
	//   b) the delayed-poll background job (§7.2) as a fallback
	return nil
}

// --- FinalizeScanProvider ----------------------------------------------------

type FinalizeScanProvider struct{}

func (p *FinalizeScanProvider) Name() string       { return "FinalizeScanProvider" }
func (p *FinalizeScanProvider) InputTopic() string { return TopicFinalizeScan }

func (p *FinalizeScanProvider) Process(ctx context.Context, msg ScanMessage, deps Dependencies) error {
	log := deps.Log.With(zap.String("scan_id", msg.ScanID), zap.String("provider", p.Name()))
	log.Info("provider started")

	// 1. Load full scan record with all provider_results
	// 2. Aggregate verdict — any infected → infected; any error without infected → error; else clean
	verdict := VerdictClean // placeholder

	// 3. Write verdict + status=completed to scan record
	// ... DB write

	// 4. Record total scan duration
	// ... fetch scan.created_at, compute duration
	deps.Metrics.ScanDuration.WithLabelValues().Observe(42.0 /* real duration */)
	deps.Metrics.ScanFinalizedTotal.WithLabelValues(string(verdict)).Inc()

	log.Info("scan finalized",
		zap.String("verdict", string(verdict)),
		zap.String("scan_id", msg.ScanID),
	)
	// No next provider scheduled — terminal step.
	return nil
}

// =============================================================================
// SECTION 8: GENERIC KAFKA CONSUMER WORKER
// =============================================================================

// ConsumerWorker wraps a Provider and drives its event loop.
// One goroutine is launched per ConsumerWorker instance.
// Multiple instances with the same consumer group share partitions.
//
// Message lifecycle:
//   receive → call provider.Process() → on success: commit offset
//                                     → on error:   don't commit (Kafka redelivers)
//                                     → on max retries: send to DLT, mark scan failed
type ConsumerWorker struct {
	provider   Provider
	consumer   *kafka.Consumer
	deps       Dependencies
	maxRetries int
}

func NewConsumerWorker(
	provider Provider,
	cfg *Config,
	deps Dependencies,
) (*ConsumerWorker, error) {

	workerCount := cfg.WorkerCounts[provider.InputTopic()]
	groupID := fmt.Sprintf("%s-%s", cfg.CGPrefix, provider.InputTopic())

	consumer, err := kafka.NewConsumer(&kafka.ConfigMap{
		"bootstrap.servers":        cfg.KafkaBrokers,
		"group.id":                 groupID,
		"auto.offset.reset":        "earliest",
		"enable.auto.commit":       false, // manual commit — crucial for atomicity
		"max.poll.interval.ms":     300000,
	})
	if err != nil {
		return nil, fmt.Errorf("create consumer for %s: %w", provider.InputTopic(), err)
	}

	if err := consumer.Subscribe(provider.InputTopic(), nil); err != nil {
		return nil, fmt.Errorf("subscribe to %s: %w", provider.InputTopic(), err)
	}

	deps.Log.Info("consumer worker created",
		zap.String("topic", provider.InputTopic()),
		zap.String("group_id", groupID),
		zap.Int("worker_instances", workerCount),
		zap.String("provider", provider.Name()),
	)

	return &ConsumerWorker{
		provider:   provider,
		consumer:   consumer,
		deps:       deps,
		maxRetries: cfg.KafkaMaxRetry,
	}, nil
}

// Run blocks, processing messages until ctx is cancelled.
// Launch as: go worker.Run(ctx)
func (w *ConsumerWorker) Run(ctx context.Context) {
	log := w.deps.Log.With(
		zap.String("topic", w.provider.InputTopic()),
		zap.String("provider", w.provider.Name()),
	)
	log.Info("consumer worker started")
	defer log.Info("consumer worker stopped")

	for {
		select {
		case <-ctx.Done():
			w.consumer.Close()
			return
		default:
		}

		kafkaMsg, err := w.consumer.ReadMessage(200 * time.Millisecond)
		if err != nil {
			// Timeout is normal — just poll again
			if err.(kafka.Error).Code() == kafka.ErrTimedOut {
				continue
			}
			log.Error("kafka read error", zap.Error(err))
			continue
		}

		w.deps.Metrics.KafkaConsumeTotal.WithLabelValues(w.provider.InputTopic()).Inc()

		// Deserialize message
		var msg ScanMessage
		// json.Unmarshal(kafkaMsg.Value, &msg) — omitted

		msgLog := log.With(zap.String("scan_id", msg.ScanID), zap.Int("attempt", msg.Attempt))
		msgLog.Info("message received")

		// Max retry check
		if msg.Attempt > w.maxRetries {
			msgLog.Error("max retries exceeded, sending to DLT",
				zap.Int("max_retries", w.maxRetries),
			)
			// TODO: publish to dead-letter topic
			// TODO: mark scan as failed in DB
			w.commitOffset(kafkaMsg) // consume it so it's not redelivered
			continue
		}

		// Process
		processErr := w.provider.Process(ctx, msg, w.deps)
		if processErr != nil {
			// Do NOT commit — Kafka will redeliver
			w.deps.Metrics.KafkaRetryTotal.WithLabelValues(w.provider.InputTopic()).Inc()
			msgLog.Warn("provider failed, message will be redelivered",
				zap.Error(processErr),
				zap.Int("attempt", msg.Attempt),
			)
			continue
		}

		// Success — commit offset
		w.commitOffset(kafkaMsg)
		msgLog.Info("message processed and offset committed")
	}
}

func (w *ConsumerWorker) commitOffset(msg *kafka.Message) {
	if _, err := w.consumer.CommitMessage(msg); err != nil {
		w.deps.Log.Error("failed to commit offset", zap.Error(err))
	}
}

// =============================================================================
// SECTION 9: HTTP HANDLERS
// =============================================================================

type APIHandler struct {
	deps     Dependencies
}

// UploadFile — POST /files
func (h *APIHandler) UploadFile(w http.ResponseWriter, r *http.Request) {
	log := h.deps.Log.With(zap.String("handler", "UploadFile"))
	start := time.Now()

	// 1. Parse multipart form
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		log.Warn("failed to parse multipart form", zap.Error(err))
		http.Error(w, "bad request", http.StatusBadRequest)
		h.deps.Metrics.FileReceiveTotal.WithLabelValues("error").Inc()
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "missing file field", http.StatusBadRequest)
		return
	}
	defer file.Close()

	log = log.With(zap.String("file_name", header.Filename), zap.Int64("size", header.Size))
	log.Info("file upload received")

	// 2. Stream to S3
	storageKey := fmt.Sprintf("uploads/%s/%s", primitive.NewObjectID().Hex(), header.Filename)
	// fileBytes, _ := io.ReadAll(file)
	// h.deps.S3.Upload(r.Context(), h.deps.Config.S3Bucket, storageKey, fileBytes, header.Header.Get("Content-Type"))

	// 3. Create FileRecord (DB write 1)
	fileID := primitive.NewObjectID()
	_ = fileID
	// h.deps.DB.Collection("files").InsertOne(r.Context(), FileRecord{...})

	// 4. Create ScanRecord (DB write 2)
	scanID := primitive.NewObjectID()
	// h.deps.DB.Collection("scans").InsertOne(r.Context(), ScanRecord{...})

	// 5. Publish to init-scan topic
	msg := ScanMessage{
		ScanID: scanID.Hex(), FileID: fileID.Hex(),
		Provider: "InitScanProvider", Attempt: 1, ProducedAt: time.Now(),
	}
	if err := h.deps.Kafka.Publish(r.Context(), TopicInitScan, msg); err != nil {
		// Kafka publish failed — DB records exist, stale-scan job will recover
		log.Error("failed to publish init-scan message, stale-scan job will recover",
			zap.Error(err),
			zap.String("scan_id", scanID.Hex()),
		)
		// Still return 202 — the scan is created and will be recovered
	}

	h.deps.Metrics.FileReceiveTotal.WithLabelValues("success").Inc()
	h.deps.Metrics.FileReceiveDuration.WithLabelValues("success").Observe(time.Since(start).Seconds())

	log.Info("file upload complete",
		zap.String("scan_id", scanID.Hex()),
		zap.String("storage_key", storageKey),
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintf(w, `{"scan_id": "%s"}`, scanID.Hex())
}

// OpswatWebhook — POST /webhooks/opswat
func (h *APIHandler) OpswatWebhook(w http.ResponseWriter, r *http.Request) {
	log := h.deps.Log.With(zap.String("handler", "OpswatWebhook"))

	// 1. Validate webhook signature
	// 2. Decode payload → extract opswatJobID
	opswatJobID := r.Header.Get("X-Opswat-Job-ID") // placeholder

	// 3. Look up scan by opswatJobID
	// scanID := ...DB lookup

	// 4. Publish to opswat-scan-result immediately (no polling needed)
	msg := ScanMessage{
		// ScanID: scanID, FileID: fileID,
		Provider:   "OpswatScanResultProvider",
		Attempt:    1,
		ProducedAt: time.Now(),
		ExtraPayload: map[string]interface{}{
			"opswat_job_id": opswatJobID,
			"source":        "webhook",
		},
	}
	if err := h.deps.Kafka.Publish(r.Context(), TopicOpswatScanResult, msg); err != nil {
		log.Error("failed to publish opswat result message", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	log.Info("opswat webhook processed, result scheduled via kafka",
		zap.String("opswat_job_id", opswatJobID),
	)
	w.WriteHeader(http.StatusOK)
}

// =============================================================================
// SECTION 10: BACKGROUND JOBS
// =============================================================================

// StaleScanJob periodically finds scans that haven't progressed and reschedules them.
type StaleScanJob struct {
	deps     Dependencies
	interval time.Duration
	threshold time.Duration
}

func (j *StaleScanJob) Run(ctx context.Context) {
	log := j.deps.Log.With(zap.String("job", "StaleScanJob"))
	log.Info("stale scan job started", zap.Duration("interval", j.interval))

	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			j.runOnce(ctx, log)
		}
	}
}

func (j *StaleScanJob) runOnce(ctx context.Context, log *zap.Logger) {
	cutoff := time.Now().Add(-j.threshold)

	// Query: scans where:
	//   status IN (in_progress, awaiting_external)
	//   AND current_provider_started_at < cutoff
	//
	// filter := bson.M{
	//     "status": bson.M{"$in": []string{"in_progress", "awaiting_external"}},
	//     "current_provider_started_at": bson.M{"$lt": cutoff},
	// }
	// cursor, _ := j.deps.DB.Collection("scans").Find(ctx, filter)

	// For each stale scan:
	//   1. Determine the correct topic for current_provider
	//   2. Re-publish Kafka message
	//   3. Update current_provider_started_at = now (reset the clock)

	staleCount := 0 // placeholder — real code iterates cursor
	log.Info("stale scan check complete",
		zap.Int("stale_found", staleCount),
		zap.Time("cutoff", cutoff),
	)
	j.deps.Metrics.StaleDetectedTotal.Add(float64(staleCount))
}

// =============================================================================
// SECTION 11: WIRING — main()
// =============================================================================
//
// Goroutine layout at runtime:
//
//   main goroutine
//     ├── HTTP server goroutine          (chi router, net/http)
//     ├── consumer goroutine × N         (one per topic × worker_count from config)
//     │     TopicInitScan         × cfg.WorkerCounts["init-scan"]
//     │     TopicFileTypeScan     × cfg.WorkerCounts["file-type-scan"]
//     │     TopicOpswatScanInit   × cfg.WorkerCounts["opswat-scan-init"]
//     │     TopicOpswatScanResult × cfg.WorkerCounts["opswat-scan-result"]
//     │     TopicClamScanInit     × cfg.WorkerCounts["clam-scan-init"]
//     │     TopicClamScanResult   × cfg.WorkerCounts["clam-scan-result"]
//     │     TopicFinalizeScan     × cfg.WorkerCounts["finalize-scan"]
//     ├── StaleScanJob goroutine
//     └── DelayedPollJob goroutine

func main() {
	cfg := &Config{
		KafkaBrokers: os.Getenv("KAFKA_BROKERS"),
		WorkerCounts: map[string]int{
			TopicInitScan:         2,
			TopicFileTypeScan:     4,
			TopicOpswatScanInit:   4,
			TopicOpswatScanResult: 4,
			TopicClamScanInit:     4,
			TopicClamScanResult:   4,
			TopicFinalizeScan:     2,
		},
		KafkaMaxRetry:             5,
		StaleScanThresholdSeconds: 300,
		StaleScanJobIntervalSecs:  60,
		LogFormat:                 "json",
	}

	// Logger
	var logger *zap.Logger
	if cfg.LogFormat == "json" {
		logger, _ = zap.NewProduction()
	} else {
		logger, _ = zap.NewDevelopment()
	}
	defer logger.Sync()

	// Metrics registry
	reg := prometheus.NewRegistry()
	metrics := NewMetrics(reg)

	// Shared dependencies
	deps := Dependencies{
		// DB:     mongoClient.Database(cfg.MongoDB),
		// S3:     newS3Client(cfg),
		// Kafka:  newKafkaProducer(cfg),
		Metrics: metrics,
		Log:     logger,
		Config:  cfg,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup

	// --- Start consumer workers ---
	providers := []Provider{
		&InitScanProvider{},
		&FileTypeScanProvider{},
		&OpswatScanInitProvider{},
		// &OpswatScanResultProvider{},
		// &ClamScanInitProvider{},
		// &ClamScanResultProvider{},
		&FinalizeScanProvider{},
	}

	for _, provider := range providers {
		workerCount := cfg.WorkerCounts[provider.InputTopic()]
		for i := 0; i < workerCount; i++ {
			worker, err := NewConsumerWorker(provider, cfg, deps)
			if err != nil {
				log.Fatalf("failed to create worker for %s: %v", provider.Name(), err)
			}
			wg.Add(1)
			go func(w *ConsumerWorker) {
				defer wg.Done()
				w.Run(ctx)
			}(worker)
		}
		logger.Info("started consumer workers",
			zap.String("provider", provider.Name()),
			zap.String("topic", provider.InputTopic()),
			zap.Int("workers", workerCount),
		)
	}

	// --- Start background jobs ---
	wg.Add(1)
	go func() {
		defer wg.Done()
		job := &StaleScanJob{
			deps:      deps,
			interval:  time.Duration(cfg.StaleScanJobIntervalSecs) * time.Second,
			threshold: time.Duration(cfg.StaleScanThresholdSeconds) * time.Second,
		}
		job.Run(ctx)
	}()

	// --- Start HTTP server ---
	handler := &APIHandler{deps: deps}
	router := chi.NewRouter()
	router.Post("/files", handler.UploadFile)
	router.Post("/webhooks/opswat", handler.OpswatWebhook)
	router.Get("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP)
	// router.Get("/scans/{id}", handler.GetScan)

	srv := &http.Server{Addr: ":8080", Handler: router}
	wg.Add(1)
	go func() {
		defer wg.Done()
		logger.Info("HTTP server listening", zap.String("addr", srv.Addr))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server error", zap.Error(err))
		}
	}()

	// --- Graceful shutdown on signal ---
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	logger.Info("shutdown signal received")
	cancel()                                               // stop all goroutines
	srv.Shutdown(context.Background())                     // drain in-flight HTTP requests
	wg.Wait()                                              // wait for all goroutines
	logger.Info("shutdown complete")
}

// =============================================================================
// SECTION 12: ATOMIC PUBLISH HELPER
// =============================================================================

// publishWithRecord writes the Kafka message AND updates the scan record's
// next_provider_scheduled_at in a single logical step.
//
// Order: DB write first → Kafka publish → (caller commits Kafka offset).
// If Kafka publish fails, the DB record remains and the stale-scan job heals it.
func publishWithRecord(ctx context.Context, topic string, msg ScanMessage, deps Dependencies) error {
	now := time.Now()

	// 1. Update scan record: next_provider_scheduled_at = now, current_provider = msg.Provider
	// filter := bson.M{"_id": scanObjectID}
	// update := bson.M{"$set": bson.M{
	//     "next_provider_scheduled_at": now,
	//     "current_provider":          msg.Provider,
	//     "current_provider_started_at": now,
	// }}
	// deps.DB.Collection("scans").UpdateOne(ctx, filter, update)
	_ = now

	// 2. Publish to Kafka
	if err := deps.Kafka.Publish(ctx, topic, msg); err != nil {
		deps.Metrics.KafkaProduceTotal.WithLabelValues(topic, "error").Inc()
		deps.Log.Error("kafka publish failed",
			zap.String("topic", topic),
			zap.String("scan_id", msg.ScanID),
			zap.Error(err),
		)
		return fmt.Errorf("kafka publish to %s: %w", topic, err)
	}

	deps.Metrics.KafkaProduceTotal.WithLabelValues(topic, "success").Inc()
	deps.Log.Info("scheduled next provider",
		zap.String("topic", topic),
		zap.String("provider", msg.Provider),
		zap.String("scan_id", msg.ScanID),
	)
	return nil
}
