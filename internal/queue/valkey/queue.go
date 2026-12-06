package valkey

// This package uses the Valkey-compat client (github.com/valkey-io/valkey-go/valkeycompat)
// to interact with Valkey-compatible streams (XAdd/XReadGroup/XAck). Use
// `valkey-go` client libraries directly if you need Valkey-specific features.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"

	valkey "github.com/valkey-io/valkey-go"
	"github.com/valkey-io/valkey-go/valkeycompat"
)

type Config struct {
	Addr      string
	Password  string
	Stream    string
	Group     string
	Consumer  string
	DLQ       string
	BlockTime time.Duration
}

type JobMessage struct {
	ID                string
	ScanID            string
	GitURL            string
	Revision          string
	Branch            string
	RequestedBy       string
	ProjectIdentifier string
	Metadata          map[string]any
	RetryCount        int
}

type Queue struct {
	client valkeycompat.Cmdable
	cfg    Config
}

// QueueClient describes the external behaviour we need from the queue (Valkey)
// so callers can mock in tests.
type QueueClient interface {
	Enqueue(ctx context.Context, job JobMessage) error
	Claim(ctx context.Context) (JobMessage, error)
	Ack(ctx context.Context, msg JobMessage) error
	Fail(ctx context.Context, msg JobMessage, reason error) error
	Client() valkeycompat.Cmdable
	Publish(ctx context.Context, event models.ProgressEvent) error
	LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error)
}

func NewQueue(cfg Config) (*Queue, error) {
	if cfg.Addr == "" {
		return nil, fmt.Errorf("redis addr is required")
	}
	if cfg.Stream == "" {
		cfg.Stream = "scan.jobs"
	}
	if cfg.Group == "" {
		cfg.Group = "scan-workers"
	}
	if cfg.Consumer == "" {
		cfg.Consumer = fmt.Sprintf("worker-%d", time.Now().UnixNano())
	}
	if cfg.DLQ == "" {
		cfg.DLQ = cfg.Stream + ".dlq"
	}
	if cfg.BlockTime == 0 {
		cfg.BlockTime = 5 * time.Second
	}

	// Create an underlying valkey client, then wrap with the redis-compatible adapter.
	vkClient, err := valkey.NewClient(valkey.ClientOption{InitAddress: []string{cfg.Addr}, Password: cfg.Password})
	if err != nil {
		return nil, err
	}
	adapter := valkeycompat.NewAdapter(vkClient)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := adapter.Ping(ctx).Result(); err != nil {
		return nil, err
	}
	if _, err := adapter.XGroupCreateMkStream(ctx, cfg.Stream, cfg.Group, "0").Result(); err != nil && !isBusyGroup(err) {
		return nil, fmt.Errorf("failed to create group: %w", err)
	}

	return &Queue{client: adapter, cfg: cfg}, nil
}

func isBusyGroup(err error) bool {
	return err != nil && strings.Contains(err.Error(), "BUSYGROUP")
}

func isNoGroup(err error) bool {
	return err != nil && strings.Contains(err.Error(), "NOGROUP")
}

func (q *Queue) Enqueue(ctx context.Context, job JobMessage) error {
	values := map[string]any{
		"scanId":            job.ScanID,
		"gitUrl":            job.GitURL,
		"revision":          job.Revision,
		"branch":            job.Branch,
		"projectIdentifier": job.ProjectIdentifier,
		"requestedBy":       job.RequestedBy,
		"retryCount":        job.RetryCount,
	}
	// Serialize metadata as JSON if present
	if len(job.Metadata) > 0 {
		if metadataJSON, err := json.Marshal(job.Metadata); err == nil {
			values["metadata"] = string(metadataJSON)
		}
	}
	_, err := q.client.XAdd(ctx, valkeycompat.XAddArgs{Stream: q.cfg.Stream, Values: values}).Result()
	return err
}

func (q *Queue) Claim(ctx context.Context) (JobMessage, error) {
	args := valkeycompat.XReadGroupArgs{Group: q.cfg.Group, Consumer: q.cfg.Consumer, Streams: []string{q.cfg.Stream, ">"}, Count: 1, Block: q.cfg.BlockTime}
	res := q.client.XReadGroup(ctx, args)
	entry, err := res.Result()
	if err != nil {
		// If the consumer group does not exist, attempt to create it and
		// retry the read once. This can happen if the group wasn't created
		// at startup (or was removed) and prevents the worker from making
		// progress with an unhelpful NOGROUP error.
		if isNoGroup(err) {
			logging.Logger.Infow("consumer group missing; trying to create group", "stream", q.cfg.Stream, "group", q.cfg.Group)
			if _, cerr := q.client.XGroupCreateMkStream(ctx, q.cfg.Stream, q.cfg.Group, "0").Result(); cerr != nil && !isBusyGroup(cerr) {
				return JobMessage{}, fmt.Errorf("failed to create group: %w", cerr)
			}
			// Retry the read once.
			res = q.client.XReadGroup(ctx, args)
			entry, err = res.Result()
			if err != nil {
				if err != nil && strings.Contains(err.Error(), "nil") {
					return JobMessage{}, nil
				}
				return JobMessage{}, err
			}
		}
		if err != nil && strings.Contains(err.Error(), "nil") {
			return JobMessage{}, nil
		}
		return JobMessage{}, err
	}
	if len(entry) == 0 || len(entry[0].Messages) == 0 {
		return JobMessage{}, nil
	}
	msg := entry[0].Messages[0]
	job := JobMessage{
		ID:                msg.ID,
		ScanID:            stringValue(msg.Values["scanId"]),
		GitURL:            stringValue(msg.Values["gitUrl"]),
		Revision:          stringValue(msg.Values["revision"]),
		Branch:            stringValue(msg.Values["branch"]),
		RequestedBy:       stringValue(msg.Values["requestedBy"]),
		ProjectIdentifier: stringValue(msg.Values["projectIdentifier"]),
	}
	if retry, ok := msg.Values["retryCount"].(string); ok {
		job.RetryCount = parseInt(retry)
	}
	// Deserialize metadata from JSON if present
	if metadataStr := stringValue(msg.Values["metadata"]); metadataStr != "" {
		var metadata map[string]any
		if err := json.Unmarshal([]byte(metadataStr), &metadata); err == nil {
			job.Metadata = metadata
		}
	}
	return job, nil
}

// If upstream returns an empty result signalled by an error type, treat as no message

func (q *Queue) Ack(ctx context.Context, msg JobMessage) error {
	if msg.ID == "" {
		return nil
	}
	_, err := q.client.XAck(ctx, q.cfg.Stream, q.cfg.Group, msg.ID).Result()
	return err
}

func (q *Queue) Fail(ctx context.Context, msg JobMessage, reason error) error {
	values := map[string]any{
		"scanId":            msg.ScanID,
		"gitUrl":            msg.GitURL,
		"revision":          msg.Revision,
		"branch":            msg.Branch,
		"requestedBy":       msg.RequestedBy,
		"projectIdentifier": msg.ProjectIdentifier,
		"retryCount":        msg.RetryCount + 1,
		"reason":            reason.Error(),
	}
	// Preserve metadata in DLQ
	if len(msg.Metadata) > 0 {
		if metadataJSON, err := json.Marshal(msg.Metadata); err == nil {
			values["metadata"] = string(metadataJSON)
		}
	}
	_, err := q.client.XAdd(ctx, valkeycompat.XAddArgs{Stream: q.cfg.DLQ, Values: values}).Result()
	return err
}

// Client exposes the underlying Valkey-compat client for reuse by caches or helpers.
func (q *Queue) Client() valkeycompat.Cmdable {
	return q.client
}

// Publish writes a ProgressEvent into the per-scan stream
func (q *Queue) Publish(ctx context.Context, event models.ProgressEvent) error {
	// reuse the EventPublisher
	p := NewEventPublisher(q.client)
	return p.Publish(ctx, event)
}

// LastEvent returns the latest ProgressEvent from the scan event stream (or nil uuid if not found)
func (q *Queue) LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error) {
	stream := eventStreamName(scanID)
	// Use XREVRANGE to get latest message
	msgs, err := q.client.XRevRangeN(ctx, stream, "+", "-", 1).Result()
	if err != nil {
		// Avoid importing the Redis client just to compare against redis.Nil.
		// Some clients return a sentinel "nil" error when there are no messages;
		// treat that the same as an empty result.
		if err != nil && strings.Contains(err.Error(), "nil") {
			return models.ProgressEvent{}, nil
		}
		return models.ProgressEvent{}, err
	}
	if len(msgs) == 0 {
		return models.ProgressEvent{}, nil
	}
	m := msgs[0]
	ev := models.ProgressEvent{}
	if id := m.Values["id"]; id != nil {
		if s, ok := id.(string); ok {
			if uid, err := uuidFromString(s); err == nil {
				ev.ID = uid
			}
		}
	}
	if ts := m.Values["timestamp"]; ts != nil {
		if s, ok := ts.(string); ok {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				ev.Timestamp = t
			}
		}
	}
	if typ := m.Values["type"]; typ != nil {
		if s, ok := typ.(string); ok {
			ev.Type = s
		}
	}
	if payload := m.Values["payloadJson"]; payload != nil {
		var p map[string]any
		if s, ok := payload.(string); ok && s != "" {
			_ = json.Unmarshal([]byte(s), &p)
		}
		ev.Payload = p
	}
	if scanId := m.Values["scanId"]; scanId != nil {
		if s, ok := scanId.(string); ok {
			if uid, err := uuidFromString(s); err == nil {
				ev.ScanID = uid
			}
		}
	}
	return ev, nil
}

func uuidFromString(s string) (uuid.UUID, error) {
	if s == "" {
		return uuid.Nil, nil
	}
	return uuid.FromString(s)
}

func parseInt(value string) int {
	if value == "" {
		return 0
	}
	i, _ := strconv.Atoi(value)
	return i
}

func stringValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// EventPublisher writes live scan events to Valkey streams.
type EventPublisher struct {
	client valkeycompat.Cmdable
}

func NewEventPublisher(client valkeycompat.Cmdable) *EventPublisher {
	return &EventPublisher{client: client}
}

func (p *EventPublisher) Publish(ctx context.Context, event models.ProgressEvent) error {
	stream := eventStreamName(event.ScanID.String())
	payload, err := event.PayloadJSON()
	if err != nil {
		return err
	}
	props := map[string]any{
		"id":          event.ID.String(),
		"timestamp":   event.Timestamp.Format(time.RFC3339),
		"type":        event.Type,
		"payloadJson": payload,
	}
	_, err = p.client.XAdd(ctx, valkeycompat.XAddArgs{Stream: stream, Values: props}).Result()
	return err
}

func eventStreamName(scanID string) string {
	return fmt.Sprintf("scan:%s:events", scanID)
}
